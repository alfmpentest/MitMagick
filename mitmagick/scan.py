# ── mitmagick/scan.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

# ─────────────────────────────────────────────
# Raw HTTP helpers (used by the Repeater / Response-editor / Fuzzer dialogs)
# ─────────────────────────────────────────────








# ─────────────────────────────────────────────
# scan — crawl + graph data
# ─────────────────────────────────────────────
# Extensions that denote a server-rendered / dynamic *page* (worth browsing).
# Anything else with an extension (js, css, json, pdf, zip, png, .bak, .env …)
# is treated as a 'file'; an extensionless path segment is a 'dir'.
PAGE_EXT = (
    '.php', '.php3', '.php4', '.php5', '.phtml',
    '.asp', '.aspx', '.ashx', '.asmx', '.jsp', '.jspx',
    '.do', '.action', '.cfm', '.cgi', '.pl',
    '.html', '.htm', '.shtml', '.xhtml',
    '.py', '.rb',
)

# Substrings that mark a URL/path as a likely API endpoint (used to filter the
# many string literals found in HTML/JS down to interesting endpoints).
# Common multi-label public suffixes, so api.example.co.uk resolves to the
# registrable domain example.co.uk (not co.uk). Not the full PSL — just the
# everyday ones — which is enough to keep subdomain scoping sane.
_MULTI_TLDS = frozenset((
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'co.jp', 'or.jp', 'ne.jp',
    'com.au', 'net.au', 'org.au', 'com.br', 'net.br', 'gov.br', 'com.cn',
    'net.cn', 'org.cn', 'com.mx', 'com.ar', 'com.co', 'co.in', 'co.za',
    'co.nz', 'co.kr', 'com.tr', 'com.sg', 'com.hk', 'com.tw', 'co.id',
    'com.my', 'com.ph', 'com.ua', 'com.pl', 'com.es', 'com.pe', 'com.ve',
))


def _host_only(netloc: str) -> str:
    """Hostname from a netloc, stripping any :port and IPv6 brackets."""
    netloc = (netloc or '').strip().lower()
    if netloc.startswith('['):
        return netloc[1:].split(']', 1)[0]
    if netloc.count(':') == 1:
        host, port = netloc.split(':')
        return host if port.isdigit() else netloc
    return netloc


def norm_url(url: str) -> str:
    """Normalise a URL for node identity / dedup: drop a non-route fragment (keep
    SPA hash routes #/… and #!…) and strip the trailing slash. Shared by the
    crawler (`scan._norm`) and the proxy's Site Structure builder so a page
    browsed by the user and the same page crawled by Selenium are one node."""
    p = urlparse(url)
    frag = p.fragment if p.fragment.startswith(('/', '!')) else ''
    return p._replace(fragment=frag).geturl().rstrip('/')


def node_status_label(node) -> str:
    """Human-readable status for the inspector that keeps the three facts a bare
    status_code conflates apart: a real HTTP status, a transport error (request
    never landed), and an unsent observed request. Used by the InfoPanel."""
    state = getattr(node, 'probe_state', 'ok')
    if state == 'error':
        why = getattr(node, 'error_reason', '') or 'no response'
        return f'ERROR — {why}'
    if state == 'unsent':
        return 'NOT SENT — unsafe method (open in Repeater)'
    sc = node.status_code
    return str(sc) if sc is not None else '—'


def node_is_failed(node) -> bool:
    """True for nodes that should be flagged in the map as a failure state: a
    transport error (no response), or a server-side error/unavailable response
    (HTTP 5xx, e.g. a 503 from a gateway whose upstream is down). 4xx are NOT
    failures — 401/403/404 are legitimate, informative attack surface."""
    if getattr(node, 'probe_state', 'ok') == 'error':
        return True
    sc = node.status_code
    return isinstance(sc, int) and sc >= 500


# ISO-639-1 language codes used to recognise a locale path segment so that
# per-locale variants of the same endpoint (…/en/auth, …/pt/auth, …/ar-MA/auth)
# can be collapsed into one representative node. A curated list (not "any two
# letters") keeps it from folding non-locale segments like /eu/ regions only
# when they're genuine language codes — and collapsing only ever happens when
# two or more variants of the same canonical path actually appear.
_ISO_639_1 = frozenset((
    'aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch '
    'co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga '
    'gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja '
    'jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv '
    'mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or '
    'os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr '
    'ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi '
    'vo wa wo xh yi yo za zh zu'
).split())

_LOCALE_SEG = re.compile(r'^([a-z]{2})(?:-[a-zA-Z]{2,4})?$')


def _locale_of(url: str):
    """Return (locale_token, segment_index) for the first path segment that is a
    language locale (e.g. 'en', 'pt', 'ar-MA', 'en-br'), or (None, -1). Only the
    2-letter base must be a known ISO-639-1 code; a region/script suffix is kept
    as part of the token but not validated."""
    try:
        segs = urlparse(url).path.strip('/').split('/')
    except Exception:
        dbg_warn('locale parse: urlparse failed', cat='scan', url_len=len(url or ''))
        return None, -1
    for i, seg in enumerate(segs):
        m = _LOCALE_SEG.match(seg)
        if m and m.group(1) in _ISO_639_1:
            return seg, i
    return None, -1


def _canonical_locale_url(url: str):
    """The URL with its first locale path segment replaced by a '{lc}' placeholder
    — a key under which all locale variants of one endpoint coincide — together
    with the detected locale. Returns (None, None) when there is no locale
    segment (so non-localised URLs are never collapsed)."""
    loc, idx = _locale_of(url)
    if loc is None:
        return None, None
    pu = urlparse(url)
    segs = pu.path.strip('/').split('/')
    segs[idx] = '{lc}'
    canon = pu._replace(path='/' + '/'.join(segs)).geturl()
    return canon, loc


def _registrable_domain(host: str) -> str:
    """eTLD+1 of a hostname (heuristic, no PSL): example.com, example.co.uk.
    IP literals and single-label hosts are returned unchanged (exact match)."""
    host = _host_only(host).strip('.')
    if not host or ':' in host:
        return host
    # IPv4 literal — match exactly.
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
        return host
    parts = host.split('.')
    if len(parts) <= 2:
        return host
    if '.'.join(parts[-2:]) in _MULTI_TLDS:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def _compile_scope_pattern(text: str):
    """Compile a scope glob/regex into a case-insensitive fullmatch pattern, or
    None when empty. '*' is a wildcard; comma/newline separates OR'd alternatives
    (e.g. 'https://*.example.com/page1/*'). Shared by the scanner (crawl gate) and
    the graph panel (display filter)."""
    text = (text or '').strip()
    if not text:
        return None
    pats = [p.strip() for p in re.split(r'[,\n]', text) if p.strip()]
    if not pats:
        return None
    rx = '|'.join('(?:%s)' % re.escape(p).replace(r'\*', '.*') for p in pats)
    try:
        return re.compile('(?:%s)\\Z' % rx, re.IGNORECASE)
    except Exception as e:
        dbg_warn('scope pattern compile failed', cat='scan', n_pats=len(pats), err=e)
        return None


# ─────────────────────────────────────────────
# Metadata-driven discovery (feature #6) — PURE parsers of robots.txt,
# sitemap.xml and VCS metadata (.git / .svn), returning the paths/URLs they
# disclose as crawl seeds. No I/O, so QA can test them directly as
# mitmagick.parse_robots / parse_sitemap / parse_git_index / parse_git_config /
# parse_svn_entries. The scanner's miners call these so there is one
# implementation of each format.
# ─────────────────────────────────────────────
def parse_robots(text: str) -> dict:
    """Parse robots.txt into {'paths': [...], 'sitemaps': [...]}. `paths` are the
    absolute paths disclosed by Disallow/Allow (leading '/', no wildcard, not the
    bare '/'), de-duplicated in first-seen order; `sitemaps` are the full URLs from
    Sitemap: lines. Comments (after '#') are stripped."""
    paths, sitemaps, seen = [], [], set()
    for line in (text or '').splitlines()[:5000]:
        line = line.split('#', 1)[0].strip()
        low = line.lower()
        if low.startswith(('disallow:', 'allow:')):
            p = line.split(':', 1)[1].strip()
            if p and p.startswith('/') and p != '/' and '*' not in p \
                    and p not in seen:
                seen.add(p)
                paths.append(p)
        elif low.startswith('sitemap:'):
            sm = line.split(':', 1)[1].strip()
            if sm and sm not in sitemaps:
                sitemaps.append(sm)
    return {'paths': paths, 'sitemaps': sitemaps}


def parse_sitemap(xml) -> dict:
    """Parse a sitemap (or sitemap index) into {'locs': [...], 'is_index': bool}.
    `locs` are the <loc> URLs in document order (de-duplicated); `is_index` is True
    for a <sitemapindex> (its locs point at child sitemaps, not pages). Accepts
    str or bytes; gzip-compressed bytes (a .xml.gz sitemap) are decompressed
    transparently."""
    if isinstance(xml, (bytes, bytearray)):
        if xml[:2] == b'\x1f\x8b':          # gzip magic
            try:
                import gzip
                xml = gzip.decompress(bytes(xml))
            except Exception:
                dbg_warn('sitemap gzip decompress failed; using raw bytes',
                         cat='scan', n_bytes=len(xml))
                xml = bytes(xml)
        xml = (xml if isinstance(xml, str)
               else bytes(xml).decode('utf-8', 'replace'))
    body = xml or ''
    locs, seen = [], set()
    for loc in re.findall(r'<loc>\s*(.*?)\s*</loc>', body, re.I | re.S):
        loc = loc.strip()
        if loc and loc not in seen:
            seen.add(loc)
            locs.append(loc)
    return {'locs': locs, 'is_index': '<sitemapindex' in body.lower()}


def parse_git_config(text: str) -> list:
    """Extract remote repository URLs from a leaked .git/config (the `url = …`
    lines under [remote …]). Informational — surfaces where the source lives."""
    out = []
    for line in (text or '').splitlines():
        s = line.strip()
        if s.lower().startswith('url'):
            val = s.split('=', 1)[1].strip() if '=' in s else ''
            if val and val not in out:
                out.append(val)
    return out


def parse_git_index(data) -> list:
    """Parse a leaked .git/index (DIRC format, versions 2–4) into the list of
    tracked file paths it records — each a high-signal crawl seed (the exact
    source files on the server). Returns [] on anything malformed. Accepts bytes
    or a path-like str is NOT read here (pure); pass the file's bytes."""
    if isinstance(data, str):
        data = data.encode('latin-1', 'ignore')
    if not data or len(data) < 12 or data[:4] != b'DIRC':
        return []
    import struct
    try:
        _sig, version, n = struct.unpack('>4sII', data[:12])
    except struct.error as e:
        dbg_warn('git index header unpack failed', cat='scan', err=e)
        return []
    if version not in (2, 3, 4) or n > 1_000_000:
        return []
    out, pos, length = [], 12, len(data)
    for _ in range(n):
        if pos + 62 > length:
            break
        flags = struct.unpack('>H', data[pos + 60:pos + 62])[0]
        namelen = flags & 0x0FFF
        name_start = pos + 62
        if namelen < 0x0FFF and name_start + namelen <= length:
            name = data[name_start:name_start + namelen]
            base = 62 + namelen
            # v2/3 entries are NUL-padded to a multiple of 8 (≥1 NUL).
            entry_len = (base + 8) & ~7
        else:
            # Long name (or v4): read up to the NUL terminator.
            nul = data.find(b'\x00', name_start)
            if nul == -1:
                break
            name = data[name_start:nul]
            entry_len = (nul + 1) - pos
            entry_len = (entry_len + 7) & ~7
        try:
            out.append(name.decode('utf-8', 'replace'))
        except Exception:
            dbg_warn('git index entry decode failed', cat='scan')
        pos += entry_len
    return out


def parse_svn_entries(text: str) -> list:
    """Parse an old-format (pre-1.7) .svn/entries file into the child file/dir
    names it lists. Entries are '\\x0c'-separated records; each record's first line
    is the name and its second the kind ('file'/'dir'). The leading record (the
    directory itself, empty name) is skipped. Modern SVN uses a binary wc.db
    instead — not handled here."""
    out = []
    for record in (text or '').split('\x0c'):
        lines = record.splitlines()
        # name on line 1, kind on line 2 ('file'/'dir'); the leading record is the
        # directory itself (empty name) and is skipped. The version-number header
        # record has no 'file'/'dir' kind on its 2nd line, so it is excluded.
        if len(lines) >= 2 and lines[0].strip() \
                and lines[1].strip() in ('file', 'dir'):
            out.append(lines[0].strip())
    return out


# ─────────────────────────────────────────────
# Broader auth injection (feature #8) — NTLM + client-certificate/mTLS. The
# six header-based types (basic/bearer/apikey/header/cookie/form) stay in
# _auth_mutations (headers/cookie); NTLM and mTLS need transport-level knobs on
# the `requests` call (an auth handler / a client cert / a CA bundle), which this
# PURE mapper returns. NTLM degrades gracefully when requests_ntlm is absent.
# ─────────────────────────────────────────────
def auth_requests_kwargs(cred) -> dict:
    """Map a credential dict (model.blank_credential shape) to the extra keyword
    arguments a `requests` call needs for NTLM / mTLS (feature #8):
        ntlm → {'auth': HttpNtlmAuth(DOMAIN\\user, password)}  (requires requests_ntlm)
        mtls → {'cert': cert_or_(cert,key)[, 'verify': ca_path]}
    Header-based types return {} (handled by _auth_mutations). On a problem it
    returns {'_auth_error': msg} (and NO auth/cert key) so the caller can log and
    proceed unauthenticated rather than crash. Pure — QA-testable (the ntlm
    graceful-degradation branch keys off REQUESTS_NTLM_AVAILABLE)."""
    if not cred:
        return {}
    t = cred.get('type')
    if t == 'ntlm':
        if not REQUESTS_NTLM_AVAILABLE:
            return {'_auth_error': 'NTLM auth requires the requests_ntlm package '
                                   '(pip install requests-ntlm)'}
        user = cred.get('username', '') or ''
        domain = cred.get('domain', '') or ''
        principal = f'{domain}\\{user}' if domain else user
        return {'auth': requests_ntlm_lib.HttpNtlmAuth(
            principal, cred.get('password', '') or '')}
    if t == 'mtls':
        cert_path = cred.get('cert_path', '') or ''
        if not cert_path:
            return {'_auth_error': 'mTLS requires a client certificate path'}
        key_path = cred.get('key_path', '') or ''
        kw = {'cert': (cert_path, key_path) if key_path else cert_path}
        if cred.get('ca_path'):
            kw['verify'] = cred['ca_path']
        if cred.get('key_password'):
            # requests/urllib3 can't supply a passphrase for an encrypted key.
            kw['_auth_warn'] = ('encrypted client keys are not supported by '
                                'requests — provide an unencrypted key')
        return kw
    return {}


def _clean_auth_kwargs(kw: dict) -> dict:
    """Strip the private '_auth_*' diagnostic keys so what remains can be splatted
    into a requests call."""
    return {k: v for k, v in (kw or {}).items() if not k.startswith('_auth')}


def _real_credential(cred):
    """A credential dict iff it carries a real auth type (not None/'none')."""
    return cred if (cred and cred.get('type') not in (None, 'none')) else None


def select_context_credential(context, forced_user, url, host_cred=None):
    """Decide which credential authenticates a request to `url` (feature #9/#8).
    PURE — operates on a Context/User (or None) so QA can unit-test the policy.

    Precedence (highest first):
      1. `host_cred` — an explicit per-host credential (e.g. from the auth-scan
         prompt) always wins over the context default.
      2. the forced user's credentials, when `forced_user` is set, enabled and
         carries a real type, AND `url` is in `context`'s scope.
      3. the context's own `auth`, when `url` is in `context`'s scope.
    Returns the chosen credential dict, or None (→ send unauthenticated / today's
    behaviour). No context, or url out of context scope with no host_cred → None."""
    if _real_credential(host_cred):
        return host_cred
    if context is None:
        return None
    try:
        if not context.in_scope(url):
            return None
    except Exception as e:
        dbg_warn('context in_scope check failed; no credential', cat='scan', err=e)
        return None
    if forced_user is not None and getattr(forced_user, 'enabled', True):
        c = _real_credential(getattr(forced_user, 'credentials', None))
        if c:
            return c
    return _real_credential(getattr(context, 'auth', None))


def apply_credential(cred) -> dict:
    """Turn a credential dict into the request mutations it implies (feature #8/#9).
    PURE: returns {'headers': {...}, 'cookie': str, 'request_kwargs': {...}} where
    headers/cookie come from the header-based types (_auth_mutations) and
    request_kwargs carries NTLM/mTLS transport knobs (auth_requests_kwargs, with
    the diagnostic keys stripped). An empty/None cred yields empty everything."""
    headers, cookie = scan._auth_mutations(cred) if cred else ({}, '')
    return {'headers': headers, 'cookie': cookie,
            'request_kwargs': _clean_auth_kwargs(auth_requests_kwargs(cred))}


def forced_auth_for(context, forced_user, url, host_cred=None):
    """THE pure forced-user/context auth decision (features #9 + #8), for the proxy
    relay and the scanner to just APPLY. Given the active `context` (or None), the
    `forced_user` (or None) and the request `url`, return:

        (headers: dict, transport_kwargs: dict)

    `headers` are the header mutations to merge onto the outgoing request (a
    cookie-type credential appears as a 'Cookie' header the caller MERGES with any
    existing Cookie, not overwrites); `transport_kwargs` are the requests-level
    knobs for NTLM/mTLS (auth/cert/verify). When nothing applies — no context, url
    out of the context's scope, no real credential — BOTH are empty, so the caller
    is a byte-for-byte no-op (today's behaviour). `host_cred` (an explicit per-host
    credential, e.g. the auth-scan prompt) takes precedence over the context
    default. Pure — QA-testable over the full matrix."""
    cred = select_context_credential(context, forced_user, url, host_cred)
    if not cred:
        return {}, {}
    parts = apply_credential(cred)
    headers = dict(parts['headers'])
    if parts['cookie']:
        headers['Cookie'] = parts['cookie']
    return headers, parts['request_kwargs']


# ─────────────────────────────────────────────
# Anti-CSRF token handling (feature #7) — PURE detection + body-refresh helpers
# (mitmagick.find_csrf_tokens / csrf_refresh_body / csrf_body_has_token). The
# replay/fuzz send path uses these to auto-refresh a stale token before sending.
# ─────────────────────────────────────────────
# Name fragments that mark a form field / meta tag as an anti-CSRF token even
# when the user hasn't listed it. The configured session 'csrf_fields' are added
# to these at call time.
_CSRF_NAME_HINTS = ('csrf', 'xsrf', 'authenticity_token',
                    '__requestverificationtoken', 'csrfmiddlewaretoken',
                    'csrf_token', 'csrf-token', '_token', 'nonce')


def _is_csrf_name(name: str, extra=()) -> bool:
    """Whether a field/param `name` looks like an anti-CSRF token."""
    low = (name or '').lower()
    if low in {e.lower() for e in extra}:
        return True
    return any(h in low for h in _CSRF_NAME_HINTS)


def find_csrf_tokens(html: str, field_names=()) -> dict:
    """Extract anti-CSRF tokens from an HTML response (feature #7). Scans hidden
    (and plain) <input> fields and <meta> tags whose name looks like a CSRF token
    (the heuristics above plus any `field_names` from the session config). Returns
    {name: value} in first-seen order. Pure — QA-testable."""
    out = {}
    body = html or ''
    # <input ... name="X" ... value="Y"> — name/value in either order.
    for tag in re.findall(r'<input\b[^>]*>', body, re.I):
        name_m = re.search(r'\bname\s*=\s*["\']([^"\']+)["\']', tag, re.I)
        val_m = re.search(r'\bvalue\s*=\s*["\']([^"\']*)["\']', tag, re.I)
        if not name_m:
            continue
        name = name_m.group(1)
        if _is_csrf_name(name, field_names) and name not in out:
            out[name] = val_m.group(1) if val_m else ''
    # <meta name="csrf-token" content="Y"> (and csrf-param / token variants).
    for tag in re.findall(r'<meta\b[^>]*>', body, re.I):
        name_m = re.search(r'\bname\s*=\s*["\']([^"\']+)["\']', tag, re.I)
        con_m = re.search(r'\bcontent\s*=\s*["\']([^"\']*)["\']', tag, re.I)
        if not name_m or not con_m:
            continue
        name = name_m.group(1)
        if _is_csrf_name(name, field_names) and name not in out:
            out[name] = con_m.group(1)
    return out


def csrf_body_has_token(body: str, field_names=()) -> bool:
    """Whether a request body carries a field that looks like an anti-CSRF token
    (urlencoded `name=...` or JSON `"name": ...`)."""
    body = body or ''
    for name in re.findall(r'(?:^|[&?])([^=&]+)=', body):
        if _is_csrf_name(unquote(name), field_names):
            return True
    for name in re.findall(r'["\']([^"\']+)["\']\s*:', body):
        if _is_csrf_name(name, field_names):
            return True
    return False


def csrf_refresh_body(body: str, tokens: dict) -> str:
    """Rewrite a request body, replacing the value of any field present in
    `tokens` with its fresh value (feature #7). Handles urlencoded bodies
    (`a=1&csrf=OLD`) and JSON (`"csrf":"OLD"`). Fields not in the body are ignored;
    a field in the body but not in `tokens` is left untouched. Pure."""
    if not tokens or not body:
        return body
    out = body
    for name, fresh in tokens.items():
        n = re.escape(name)
        # urlencoded: name=value up to & or end
        out = re.sub(rf'((?:^|[&?]){n}=)[^&]*', rf'\g<1>{quote(str(fresh))}', out)
        # JSON: "name": "value"
        out = re.sub(rf'(["\']{n}["\']\s*:\s*["\'])[^"\']*(["\'])',
                     rf'\g<1>{fresh}\g<2>', out)
    return out


class SafePathList:
    """Allowlist of 'safe' URL paths, controlling where the crawler may perform
    state-changing interactions (control clicks, form submits, non-GET replays/
    probes). Passive GET navigation is never gated by this.

    Each line is a glob matched against the URL path (with its query): '*' is a
    wildcard, '#' starts a comment, blank lines are ignored. A rule without a
    leading '/' is anchored at the start of the path anyway. When disabled,
    everything is allowed; when enabled with no rules, nothing is allowed (a
    read-only crawl)."""

    def __init__(self, text: str = '', enabled: bool = True, kind='whitelist'):
        """Build from the raw textbox content, the on/off flag and the list type:
        'whitelist' allows only what matches, 'blacklist' allows all but that. A rule
        that is one plain word matches that whole word anywhere in the path or query;
        any other rule is a glob as described above. An empty blacklist allows
        everything."""
        self.enabled = bool(enabled)
        self.kind = safety_type_value(kind, 'whitelist')
        self.raw = text or ''
        self._words = {r.lower() for r in safety_rules(self.raw) if r.isalpha()}
        self._rx = self._compile(self.raw)
        # Exact (non-glob) rules the user typed — deliberate full paths that
        # override the destructive veto (a glob like '*delete*' never does).
        self._exact_rx = self._compile_exact(self.raw)
        # Concrete paths added at scan time when the crawler auto-probed a
        # heuristically-safe endpoint — an auditable record of what was touched.
        self.dynamic: list = []
        self._dyn_seen: set = set()

    @staticmethod
    def _compile(text: str):
        """Compile the non-comment lines into one case-insensitive fullmatch
        regex, or None when there are no usable rules."""
        rules = []
        for line in (text or '').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if not line.startswith('/') and '://' not in line:
                line = '/' + line
            rules.append(line)
        if not rules:
            return None
        rx = '|'.join('(?:%s)' % re.escape(r).replace(r'\*', '.*') for r in rules)
        try:
            return re.compile('(?:%s)\\Z' % rx, re.IGNORECASE)
        except Exception as e:
            dbg_warn('safe-path glob compile failed', cat='scan',
                     n_rules=len(rules), err=e)
            return None

    @staticmethod
    def _compile_exact(text: str):
        """Compile only the exact (non-glob, no '*') rules — deliberate full paths
        the user typed. A match here overrides the destructive veto; wildcard
        rules and the read-verb defaults never override."""
        rules = []
        for line in (text or '').splitlines():
            line = line.strip()
            if not line or line.startswith('#') or '*' in line:
                continue
            if not line.startswith('/') and '://' not in line:
                line = '/' + line
            rules.append(line)
        if not rules:
            return None
        rx = '|'.join('(?:%s)' % re.escape(r) for r in rules)
        try:
            return re.compile('(?:%s)\\Z' % rx, re.IGNORECASE)
        except Exception as e:
            dbg_warn('safe-path exact compile failed', cat='scan',
                     n_rules=len(rules), err=e)
            return None

    @staticmethod
    def _path_of(url: str) -> str:
        """The path(+query) of a URL, used for matching and for recording."""
        try:
            pu = urlparse(url)
            return (pu.path or '/') + (('?' + pu.query) if pu.query else '')
        except Exception:
            dbg_warn('safe-path urlparse failed; using raw url', cat='scan')
            return url or '/'

    def _matches(self, url: str) -> bool:
        """True if `url`'s path(+query) matches a rule."""
        path = self._path_of(url)
        # Split like the destructive checks, camelCase included: doLogout → do, logout.
        if self._words and self._words.intersection(
                w.lower() for w in re.findall(r'[A-Z]?[a-z]+|[A-Z]+', path)):
            return True
        return bool(self._rx is not None
                    and (self._rx.match(path) or self._rx.match(url or '')))

    def allows(self, url: str) -> bool:
        """True if an interaction with `url` is permitted: always when disabled,
        otherwise by the list type (so an enabled-but-empty whitelist permits
        nothing). Paths added with add() count as allowed."""
        if not self.enabled:
            return True
        if self._path_of(url) in self._dyn_seen:
            return True
        return self._matches(url) == (self.kind == 'whitelist')

    def is_explicit(self, url: str) -> bool:
        """True if `url`'s path matches an exact (non-glob) rule the user typed —
        a deliberate opt-in that overrides the destructive veto so the crawler
        will auto-send it. Only for an enabled whitelist: in a blacklist, an exact
        path is one the user wants blocked."""
        if not self.enabled or self.kind != 'whitelist' or self._exact_rx is None:
            return False
        path = self._path_of(url)
        return bool(self._exact_rx.match(path) or self._exact_rx.match(url or ''))

    def add(self, url: str) -> bool:
        """Record a concrete path the crawler auto-probed, so it's part of the
        live whitelist (and auditable). Returns True the first time a given path
        is added."""
        path = self._path_of(url)
        if path in self._dyn_seen:
            return False
        self._dyn_seen.add(path)
        self.dynamic.append(path)
        return True


# Substrings that mark a URL as an API/data endpoint rather than a page or
# static asset. Kept broad and *categorical* (REST roots, RPC, GraphQL, auth,
# schemas, data shapes, platform conventions) so discovery generalises across
# sites instead of matching one product. Over-matching is cheap: a guessed
# endpoint that turns out to return the HTML shell is dropped automatically by
# the SPA-fallback filter, so only real (non-HTML) endpoints survive.
API_HINTS = (
    # REST / RPC / generic service roots
    '/api', '/apis/', '/rest', '/restapi', '/rpc', '/jsonrpc', '/json-rpc',
    '/services/', '/service/', '/svc/', '/ws/', '/webservice', '/ajax',
    '/xhr/', '/backend/', '/internal/', '/private/', '/public/api',
    # GraphQL
    'graphql', '/gql', '/graphiql',
    # Versioned APIs (v1..v9, plus /api/v…)
    '/v1/', '/v2/', '/v3/', '/v4/', '/v5/', '/v6/', '/v7/', '/v8/', '/v9/',
    '/api/v', '/api-v',
    # Auth / identity
    '/oauth', '/auth/', '/authenticate', '/token', '/session', '/sso',
    '/openid', '/saml', '/.well-known/', '/userinfo',
    # Schemas / docs / discovery
    '/swagger', '/openapi', '/api-docs', '/apidocs', '/redoc', '/wsdl',
    '/odata', '/_schema', '/schema.json',
    # Data shapes / formats
    '.json', '.xml', '/json', '/feed', '/rss', '/atom', '/data/', '/query',
    '/graph/', '/search', '/export', '/download',
    # CMS / framework data conventions
    '/wp-json', '/wp-admin/admin-ajax.php', '/_next/data/', '/page-data/',
    '/__data.json', '/index.json', '/manifest.json',
    # Modern API conventions (serverless / RPC / gateways)
    '/trpc/', '/.netlify/functions/', '/.netlify/', '/functions/v1/',
    '/edge-functions/', '/bff/', '/gateway/', '/graphql/', '/hasura/',
)

# Substrings that DISQUALIFY a URL from being an API endpoint even if it would
# otherwise match a hint (query string, .json, …). These are framework/media
# plumbing — image optimizers, tracking/telemetry, service workers — that flood
# the graph with noise. Kept categorical so it generalises across sites, not one
# product. Checked against the full URL (so query-string proxies are caught too).
API_NOISE = (
    # Image optimizers / media proxies — never an application API
    '/_next/image', '/_vercel/image', '/_ipx/', '/_image?', '/cdn-cgi/image/',
    '/cdn-cgi/imagedelivery', '/imgproxy/', '/image/resize', '/i/resize',
    '/wp-content/uploads/',
    # Analytics / telemetry / tracking / RUM / ads (data sinks, not the app API)
    'google-analytics', 'googletagmanager', '/gtag/', '/gtm.js', '/ga.js',
    '/collect?', '/analytics', '/telemetry', '/beacon', '/pixel', '/track?',
    '/rum', 'doubleclick', '/tr?id=', 'hotjar', 'sentry', 'segment.io',
    'mixpanel', 'amplitude', 'clarity.ms', 'datadoghq', 'newrelic', 'bugsnag',
    # Service worker / build manifests that aren't data APIs
    '/sw.js', '/service-worker', '/workbox-', '/asset-manifest.json',
)

# Realtime transports & dev-server churn — framework-agnostic noise that should
# never be recorded as an endpoint (socket.io, SockJS, webpack/Vite HMR, …).
NOISE_PATHS = (
    '/socket.io/', '/sockjs/', '/sockjs-node/', '__webpack_hmr',
    'hot-update', '/@vite/', '/__vite', '/livereload', '/browser-sync',
    '/_next/webpack-hmr', '/ws',
)

# Texts that indicate a state-changing / destructive action — never auto-clicked
DESTRUCTIVE = (
    'delete', 'remove', 'destroy', 'uninstall', 'stop', 'kill', 'shutdown',
    'reboot', 'restart', 'reset', 'logout', 'log out', 'sign out',
    'clear', 'drop', 'format', 'rebuild', 'force', 'prune', 'disable',
    'excluir', 'remover', 'apagar', 'parar', 'sair', 'reiniciar',
)

# Broader set of mutating verbs (DESTRUCTIVE + create/save/…) avoided when the
# crawler clicks controls to simulate a user — so it triggers read-style API
# calls (search, sort, paginate, view) without creating/changing server state.
MUTATING = DESTRUCTIVE + (
    'create', 'add ', 'new', 'save', 'submit', 'confirm', 'apply', 'upload',
    'install', 'enable', 'edit', 'update', 'import', 'export', 'run', 'execute',
    'backup', 'restore', 'generate', 'send', 'invite', 'pay', 'purchase',
    'criar', 'adicionar', 'salvar', 'enviar', 'guardar', 'crear',
)


# ─────────────────────────────────────────────
# Scan modes — one profile per intensity. Each tunes the crawler (pacing,
# interaction budget, page-settle caps, asset cap) and the set of tech-scan
# probes that may run. Every mode is as fast as it can be *within its scope*:
#   • Stealth    — throttled, low-noise: paces requests to slip under WAF /
#                  rate-limits and avoid disrupting the target; passive tech
#                  probes only (no port scan, brute-force or active WAF probing).
#   • Normal     — balanced: no artificial throttle but a steady footprint that
#                  won't hammer the target; the standard tech-probe set.
#   • Aggressive — maximum coverage: no throttle, heavier interaction and every
#                  probe (incl. common-path discovery, OPTIONS and active WAF
#                  fingerprinting); does not spare the target's service.
# 'page_delay' is a (min, max) seconds range slept before each navigation.
# 'tech_probes' names gate fingerprint_target()'s jobs (see that method).

# ─────────────────────────────────────────────
# Active API-endpoint discovery (unauthenticated probing). Two tiers:
#   • High-signal (Normal + Aggressive): self-documenting spec endpoints,
#     framework actuators/health, well-known discovery files and API roots —
#     few requests, mostly public, low WAF exposure. A swagger/openapi hit is
#     gold: its body lists the whole API, which is then mined and probed.
#   • Wordlist fuzzing (Aggressive only): a comprehensive path wordlist expanded
#     under the API bases that actually exist (a 404 base is skipped), so volume
#     stays bounded. NOT user-like navigation — gated to the mode the user opts
#     into. Endpoints that need auth (401/403) are kept as nodes so the status
#     and response are visible for analysis (they are NOT chased further).
API_PROBE_WELLKNOWN = (
    # OpenAPI / Swagger specs (a hit lists the entire API surface)
    '/swagger.json', '/swagger/v1/swagger.json', '/swagger/v2/swagger.json',
    '/openapi.json', '/openapi.yaml', '/openapi/v3', '/v1/openapi.json',
    '/v2/openapi.json', '/api/swagger.json', '/api/openapi.json',
    '/api-docs', '/api/api-docs', '/v2/api-docs', '/v3/api-docs',
    '/swagger-resources', '/swagger-ui.html', '/swagger/index.html',
    '/redoc', '/docs', '/api/docs', '/api/schema', '/graphql/schema',
    # API roots / version discovery
    '/api', '/api/', '/api/v1', '/api/v2', '/api/v3', '/rest', '/rest/',
    '/services', '/graphql', '/api/graphql', '/graphql/v1', '/query', '/rpc',
    # Health / ops / framework actuators (frequently unauthenticated)
    '/health', '/healthz', '/livez', '/readyz', '/ready', '/status', '/ping',
    '/version', '/info', '/metrics', '/actuator', '/actuator/health',
    '/actuator/info', '/actuator/env', '/actuator/mappings', '/actuator/beans',
    # Well-known & discovery
    '/.well-known/security.txt', '/.well-known/openid-configuration',
    '/.well-known/oauth-authorization-server',
    '/.well-known/assetlinks.json', '/.well-known/apple-app-site-association',
    # CMS / framework data conventions
    '/wp-json', '/wp-json/wp/v2', '/wp-json/wp/v2/users',
)

# Prefixes under which the Aggressive wordlist is expanded (only if they exist).
API_PROBE_BASES = ('/api/', '/api/v1/', '/api/v2/', '/api/v3/',
                   '/rest/', '/services/', '/')

# Comprehensive resource/endpoint wordlist for Aggressive fuzzing. Categorical
# (auth, users, commerce, content, geo, ops, docs, admin) so it generalises
# across sites rather than matching one product. De-duplicated at import.
_API_PROBE_WORDS = (
    # auth / identity
    'login', 'logout', 'register', 'signup', 'signin', 'signout', 'auth',
    'authenticate', 'authorize', 'token', 'tokens', 'refresh', 'oauth',
    'oauth2', 'sso', 'session', 'sessions', 'password', 'forgot-password',
    'reset-password', 'change-password', 'verify', 'verify-email', 'otp',
    '2fa', 'mfa', 'captcha', 'permissions', 'roles', 'role', 'scopes',
    'consent', 'credentials', 'keys', 'apikeys', 'api-keys',
    # users / accounts / profiles
    'users', 'user', 'accounts', 'account', 'profile', 'profiles', 'me',
    'members', 'member', 'customers', 'customer', 'clients', 'client',
    'contacts', 'contact', 'employees', 'drivers', 'driver', 'riders', 'rider',
    'passengers', 'passenger', 'partners', 'partner', 'admins', 'admin',
    'staff', 'teams', 'team', 'groups', 'group', 'organizations',
    'organization', 'orgs', 'org', 'tenants', 'tenant', 'devices', 'device',
    # commerce
    'orders', 'order', 'cart', 'carts', 'checkout', 'payments', 'payment',
    'pay', 'transactions', 'transaction', 'invoices', 'invoice', 'billing',
    'subscriptions', 'subscription', 'plans', 'plan', 'pricing', 'prices',
    'products', 'product', 'catalog', 'categories', 'category', 'items',
    'item', 'inventory', 'stock', 'shipping', 'shipments', 'shipment',
    'delivery', 'deliveries', 'coupons', 'coupon', 'discounts', 'discount',
    'promotions', 'promo', 'refunds', 'refund', 'wallet', 'balance', 'credits',
    'rewards', 'points', 'cards', 'card', 'banks', 'transfers',
    # content / media
    'files', 'file', 'upload', 'uploads', 'download', 'downloads', 'documents',
    'document', 'images', 'image', 'media', 'assets', 'asset', 'attachments',
    'attachment', 'avatars', 'avatar', 'photos', 'videos', 'content', 'posts',
    'post', 'comments', 'comment', 'reviews', 'review', 'ratings', 'messages',
    'message', 'chat', 'notifications', 'notification', 'feed', 'articles',
    'article', 'blog', 'news', 'pages', 'page', 'tags', 'tag', 'search',
    'autocomplete', 'suggest', 'recommendations',
    # geo / rides / booking
    'locations', 'location', 'places', 'place', 'geocode', 'address',
    'addresses', 'cities', 'city', 'countries', 'country', 'regions', 'region',
    'zones', 'zone', 'routes', 'route', 'trips', 'trip', 'rides', 'ride',
    'bookings', 'booking', 'reservations', 'reservation', 'tracking', 'track',
    'maps', 'distance', 'eta', 'fares', 'fare', 'estimate',
    # ops / config / system
    'config', 'configuration', 'settings', 'setting', 'preferences',
    'features', 'feature-flags', 'flags', 'meta', 'metadata', 'stats',
    'statistics', 'analytics', 'logs', 'log', 'events', 'event', 'audit',
    'jobs', 'job', 'tasks', 'task', 'queue', 'webhooks', 'webhook',
    'callbacks', 'callback', 'export', 'import', 'sync', 'backup', 'migrate',
    'batch', 'bulk', 'validate', 'health', 'ping', 'status', 'version',
    # docs / schema / dev
    'swagger', 'openapi', 'api-docs', 'docs', 'schema', 'spec', 'graphiql',
    'playground', 'explorer', 'console', 'debug', 'test', 'echo', 'whoami',
    # admin / internal / support
    'dashboard', 'reports', 'report', 'manage', 'management', 'internal',
    'support', 'tickets', 'ticket', 'faq', 'help', 'feedback', 'survey',
    'forms', 'form', 'fields', 'field', 'templates', 'template',
)
API_PROBE_WORDLIST = tuple(dict.fromkeys(_API_PROBE_WORDS))

# Common static / metadata / exposure files a directory fuzzer should always
# check — the file-side counterpart to the API wordlist (which is endpoint-only
# and so was missing robots.txt, sitemap.xml, …). Probed in EVERY mode (these are
# benign GETs, high-signal, and robots.txt/sitemap.xml seed further paths). Kept
# distinct from API_PROBE_WELLKNOWN (security.txt already lives there).
COMMON_FILES = (
    # crawler / metadata conventions
    '/robots.txt', '/sitemap.xml', '/sitemap_index.xml', '/sitemap-index.xml',
    '/humans.txt', '/ads.txt', '/app-ads.txt', '/crossdomain.xml',
    '/clientaccesspolicy.xml', '/manifest.json', '/manifest.webmanifest',
    '/browserconfig.xml', '/favicon.ico', '/.well-known/',
    '/.well-known/change-password',
    # frequently-exposed source / config / status artefacts
    '/.git/HEAD', '/.git/config', '/.git/index', '/.gitignore',
    '/.svn/entries', '/.env', '/.htaccess',
    '/web.config', '/package.json', '/composer.json', '/Dockerfile',
    '/.DS_Store', '/server-status', '/server-info', '/phpinfo.php', '/info.php',
    '/.well-known/assetlinks.json',
)

# ── Content-discovery wordlists (the Fuzzing scan type brute-forces these at the
#    web root so it surfaces PAGES, FILES and APIs, not just API resources).
#    Categorical (admin/auth/dev/infra/content/cms), so they generalise across
#    sites rather than matching one product. ──────────────────────────────────
# Directory / page names, probed bare at the root (e.g. /admin, /backup, /dev).
# The small fallback for FUZZ_DIRS below, used only when the bundled wordlist file
# is missing.
FUZZ_DIRS_BUILTIN = (
    # admin / panels / accounts
    'admin', 'administrator', 'administration', 'admins', 'panel', 'cpanel',
    'controlpanel', 'adminpanel', 'manage', 'manager', 'management', 'console',
    'dashboard', 'backend', 'backoffice', 'portal', 'webadmin', 'phpmyadmin',
    'pma', 'adminer', 'myadmin', 'wp-admin', 'user', 'users', 'account',
    'accounts', 'profile', 'members',
    # auth
    'login', 'logout', 'signin', 'signup', 'register', 'auth', 'oauth', 'sso',
    # dev / test / staging / archive
    'dev', 'development', 'test', 'testing', 'tests', 'staging', 'stage', 'demo',
    'beta', 'qa', 'sandbox', 'tmp', 'temp', 'old', 'new', 'bak', 'backup',
    'backups', 'archive', 'archives', 'sample', 'samples', 'example', 'examples',
    # infra / config / system
    'config', 'configuration', 'conf', 'settings', 'setup', 'install',
    'installer', 'includes', 'include', 'inc', 'lib', 'libs', 'vendor', 'src',
    'app', 'application', 'system', 'sys', 'core', 'internal', 'private',
    'secret', 'secure', 'hidden', 'cgi-bin', 'bin', 'scripts', 'script',
    # content / storage
    'uploads', 'upload', 'files', 'file', 'download', 'downloads', 'media',
    'assets', 'static', 'public', 'data', 'db', 'database', 'sql', 'dump',
    'dumps', 'logs', 'log', 'images', 'img', 'css', 'js', 'fonts', 'docs',
    'doc', 'documentation', 'documents',
    # apps / cms / sections
    'blog', 'shop', 'store', 'cms', 'wp', 'wordpress', 'joomla', 'drupal',
    'api', 'rest', 'graphql', 'mobile', 'apps', 'web', 'site', 'home', 'main',
    'search', 'contact', 'about', 'help', 'support', 'status', 'health',
)



# The Directory wordlist's default: SecLists Discovery/Web-Content/common.txt, the
# list ffuf / gobuster guides start with (a superset of dirb's default common.txt).
FUZZ_DIRS = bundled_wordlist('directories.txt', FUZZ_DIRS_BUILTIN)

# The Fuzzing pass's root path wordlist as editable text (Scan Settings ▸ Manage
# fuzzer-scan shows this when the user hasn't loaded one of their own).
DEFAULT_FUZZ_WORDLIST = '\n'.join(FUZZ_DIRS)


def fuzz_words_from_text(text):
    """Parse a user fuzzing wordlist (one path per line; blank lines and '#'
    comments skipped, a leading '/' optional) into a de-duplicated tuple. Empty /
    blank text → the built-in FUZZ_DIRS."""
    words = []
    for line in (text or '').splitlines():
        w = line.strip()
        if not w or w.startswith('#'):
            continue
        words.append(w.lstrip('/'))
    words = tuple(dict.fromkeys(w for w in words if w))
    return words or FUZZ_DIRS


PROBE_MISS_BODY_MAX = 4096  # how much of a 404 probe's body stays in memory
FUZZ_MAX_DEPTH = 5      # Manage fuzzer-scan's Subfolders upper bound


def fuzz_depth_value(value) -> int:
    """A subfolder depth from a setting or a typed value, clamped to its range
    (anything unreadable is 1, the plain wordlist)."""
    try:
        return max(1, min(FUZZ_MAX_DEPTH, int(value)))
    except (TypeError, ValueError):
        dbg('fuzz depth unreadable; defaulting to 1', cat='scan', kind=type(value).__name__)
        return 1


def fuzz_exts_value(value) -> tuple:
    """The known extensions in `value`, in FUZZ_EXTENSIONS order."""
    chosen = set(value or ())
    return tuple(e for e in FUZZ_EXTENSIONS if e in chosen)


FUZZ_MODES = (('full', 'Full-sweep'), ('skip404', 'Skip 404'))


def fuzz_mode_value(value, default='skip404') -> str:
    """`value` when it is a known subfolder mode, else `default`."""
    return value if value in dict(FUZZ_MODES) else default


def fuzz_paths(words, depth=1, exts=(), is_missing=None):
    """Every wordlist path up to `depth` subfolders, shallowest first, each bare and
    then with every extension: words (a, b), depth 2, exts (.php) gives /a, /a.php,
    /b, /b.php, /a/a, /a/a.php, /a/b, /a/b.php, … Lazy, as the count multiplies fast
    (see fuzz_path_count).

    With `is_missing(path)`, nothing is tried below a bare path it says is missing.
    It is asked after that path and its extensions were yielded, so the caller has
    already requested them."""
    words = tuple(dict.fromkeys(w.strip('/') for w in words if w.strip('/')))
    if is_missing is None:
        for level in range(1, depth + 1):
            for combo in itertools.product(words, repeat=level):
                path = '/' + '/'.join(combo)
                yield path
                for ext in exts:
                    yield path + ext
        return
    parents = ['']
    for level in range(1, depth + 1):
        found = []
        for parent in parents:
            for word in words:
                path = parent + '/' + word
                yield path
                for ext in exts:
                    yield path + ext
                if level < depth and not is_missing(path):
                    found.append(path)
        parents = found


def fuzz_path_count(words, depth=1, exts=()) -> int:
    """How many paths fuzz_paths() yields for the same arguments, at most: skipping
    missing paths only makes it fewer."""
    n = len({w.strip('/') for w in words if w.strip('/')})
    return sum(n ** level for level in range(1, depth + 1)) * (1 + len(exts))


# Common standalone file base names, each paired with FUZZ_EXTENSIONS at the
# root (e.g. config.php, backup.zip, db.sql, .env.bak, wp-config.php.old).
FUZZ_FILE_STEMS = (
    'index', 'default', 'home', 'main', 'app', 'application', 'config',
    'configuration', 'settings', 'setup', 'install', 'database', 'db', 'data',
    'backup', 'backups', 'bak', 'dump', 'export', 'users', 'accounts', 'admin',
    'administrator', 'login', 'test', 'dev', 'info', 'phpinfo', 'readme',
    'changelog', 'license', 'todo', 'notes', 'old', 'new', 'temp', 'tmp',
    'secret', 'secrets', 'credentials', 'creds', 'password', 'passwords',
    'passwd', 'key', 'keys', 'private', 'server', 'web', 'site', 'error',
    'access', 'debug', 'wp-config', 'connection', 'connect', 'env',
    'docker-compose', 'composer', 'package', 'webpack', 'gulpfile',
)

# Extensions appended to FUZZ_FILE_STEMS. The first FUZZ_EXT_CORE entries are the
# highest-signal (used in Stealth); the full list is used in Aggressive. Ordered
# so a mode slice keeps the most valuable ones. Categorical: scripting, markup,
# data, config, archive, backup, db, editor leftovers.
FUZZ_EXTENSIONS = (
    # core (Stealth) — scripting + markup + the classic leak archives/backups
    '.php', '.html', '.txt', '.json', '.xml', '.bak', '.old', '.zip',
    # medium (Normal) — more scripting/markup, data, config, db, archives
    '.aspx', '.asp', '.jsp', '.htm', '.do', '.action', '.yml', '.yaml', '.csv',
    '.ini', '.conf', '.config', '.cfg', '.env', '.sql', '.db', '.sqlite',
    # aggressive — long-tail scripting, archives, backups, editor/VCS leftovers
    '.php5', '.phps', '.phtml', '.cgi', '.pl', '.py', '.rb', '.shtml', '.xhtml',
    '.properties', '.toml', '.dump', '.mdb', '.tar', '.tar.gz', '.tgz', '.gz',
    '.7z', '.rar', '.bak1', '.orig', '.save', '.swp', '~', '.tmp', '.log',
    '.pem', '.key', '.crt', '.inc',
)
FUZZ_EXT_CORE = 8     # FUZZ_EXTENSIONS[:8] — Stealth
FUZZ_EXT_MED  = 24    # FUZZ_EXTENSIONS[:24] — Normal

# Common subdomain labels the Fuzzing scan type brute-forces against the
# registrable domain (DNS resolution confirms each before it's reported), so the
# fuzzer surfaces hosts the site never links to. This small categorical list is
# only the fallback for SUBDOMAIN_WORDLIST below, when the bundled file is missing.
SUBDOMAIN_WORDLIST_BUILTIN = (
    'www', 'api', 'app', 'admin', 'dev', 'test', 'staging', 'stage', 'mail',
    'webmail', 'remote', 'vpn', 'ns1', 'ns2', 'smtp', 'pop', 'imap', 'm',
    'mobile', 'portal', 'dashboard', 'cpanel', 'whm', 'autodiscover', 'cdn',
    'static', 'assets', 'img', 'images', 'media', 'files', 'download', 'upload',
    'docs', 'support', 'help', 'status', 'blog', 'shop', 'store', 'secure',
    'login', 'auth', 'sso', 'account', 'accounts', 'my', 'beta', 'demo', 'qa',
    'uat', 'sandbox', 'internal', 'intranet', 'corp', 'git', 'gitlab', 'jenkins',
    'jira', 'confluence', 'ci', 'build', 'registry', 'docker', 'k8s',
    'kubernetes', 'grafana', 'kibana', 'prometheus', 'monitor', 'monitoring',
    'metrics', 'log', 'logs', 'elk', 'db', 'database', 'mysql', 'postgres',
    'redis', 'mongo', 'sql', 'backup', 'old', 'new', 'legacy', 'archive', 'web',
    'web1', 'web2', 'server', 'host', 'gateway', 'gw', 'proxy', 'lb', 'edge',
    'origin', 'api1', 'api2', 'apiv1', 'apiv2', 'rest', 'graphql', 'ws',
    'socket', 'push', 'notify', 'events', 'analytics', 'track', 'ads', 'pay',
    'payment', 'payments', 'billing', 'checkout', 'order', 'crm', 'erp', 'hr',
    'wiki', 'forum', 'community', 'news', 'careers', 'jobs', 'partner',
    'partners', 'client', 'clients', 'customer', 'cloud', 'aws', 'azure', 'gcp',
    's3', 'storage', 'cache', 'queue', 'mq', 'broker', 'auth2', 'id', 'identity',
    'oauth', 'idp', 'ldap', 'ad', 'dns', 'ftp', 'sftp', 'ssh', 'rdp', 'phpmyadmin',
)
# The Subdomain wordlist's default: SecLists Discovery/DNS/
# subdomains-top1million-5000.txt, the usual first list for gobuster dns / ffuf,
# ordered by popularity so a mode's slice keeps the most common names.
SUBDOMAIN_WORDLIST = tuple(w.strip('.').lower() for w in bundled_wordlist(
    'subdomains.txt', SUBDOMAIN_WORDLIST_BUILTIN))
# How much of the default list each intensity tries (a user's own list is always
# tried in full). Stealth keeps to the most common names.
SUBDOMAIN_BRUTE_N = {'Stealth': 1000, 'Normal': len(SUBDOMAIN_WORDLIST),
                     'Aggressive': len(SUBDOMAIN_WORDLIST)}
SUBDOMAIN_DNS_WORKERS = 20   # concurrent DNS lookups when no delay is set

# The Subdomain wordlist as editable text (Manage fuzzer-scan shows this when the
# user hasn't loaded one of their own).
DEFAULT_SUBDOMAIN_WORDLIST = '\n'.join(SUBDOMAIN_WORDLIST)


def fuzz_subdomains_from_text(text):
    """Parse a user subdomain wordlist (one label per line; blank lines and '#'
    comments skipped, dots at either end dropped, lower-cased) into a de-duplicated
    tuple. Empty / blank text → the built-in SUBDOMAIN_WORDLIST."""
    words = []
    for line in (text or '').splitlines():
        w = line.strip()
        if not w or w.startswith('#'):
            continue
        words.append(w.strip('.').lower())
    words = tuple(dict.fromkeys(w for w in words if w))
    return words or SUBDOMAIN_WORDLIST


# What the Fuzzing scan type fuzzes: subdomains (FUZZ.example.com), directories
# (example.com/FUZZ), or both (FUZZ1.example.com/FUZZ2: every subdomain found is
# itself directory-fuzzed).
FUZZ_TARGETS = (('subdomain', 'Subdomain'), ('directory', 'Directory'))


def fuzz_targets_value(value) -> tuple:
    """The known fuzz targets in `value`, in FUZZ_TARGETS order; none known →
    both (the scan always fuzzes something)."""
    chosen = set(value or ())
    out = tuple(k for k, _label in FUZZ_TARGETS if k in chosen)
    return out or tuple(k for k, _label in FUZZ_TARGETS)

SCAN_MODES = {
    'Stealth': {
        'page_delay':     (1.5, 4.0),
        'max_clicks':     10,
        'max_assets':     250,
        'ready_quiet':    0.5,
        'ready_hard_cap': 12.0,
        # Per-page-template query cap: crawl at most N distinct query-string
        # variants of the same path (SPA ?tab=/pagination/row-id params all hit
        # the same view). Enough to surface its endpoints/POSTs without
        # re-walking one view hundreds of times. None = unlimited (Aggressive).
        'query_variant_cap': 5,
        # Passive only — no port scan / brute-force / active probing.
        'tech_probes':    ('wapp', 'techcli', 'sec_headers', 'tls', 'dns',
                           'http_versions', 'cname'),
    },
    'Normal': {
        'page_delay':     (0.0, 0.0),
        'max_clicks':     25,
        'max_assets':     400,
        'ready_quiet':    0.45,
        'ready_hard_cap': 12.0,
        'query_variant_cap': 20,
        'tech_probes':    ('wapp', 'techcli', 'sec_headers', 'tls', 'dns',
                           'http_versions', 'cname', 'favicon', 'site_meta',
                           'wafw00f', 'ports', 'whatweb', 'nmap'),
    },
    'Aggressive': {
        'page_delay':     (0.0, 0.0),
        'max_clicks':     60,
        'max_assets':     800,
        'ready_quiet':    0.4,
        'ready_hard_cap': 12.0,
        'query_variant_cap': None,     # no restraint — crawl every variant
        'tech_probes':    ('wapp', 'techcli', 'sec_headers', 'tls', 'dns',
                           'http_versions', 'cname', 'favicon', 'site_meta',
                           'wafw00f', 'ports', 'whatweb', 'nmap', 'whois',
                           'cms_version', 'common_paths', 'options', 'waf'),
    },
}
DEFAULT_SCAN_MODE = 'Normal'


class scan:
    """Scan feature: drives the headless browser to crawl a target, captures
    requests/responses, discovers assets/endpoints, and emits SiteNode objects
    (the graph at the data level — the gui renders them)."""
    # ── Adaptive timing (upper bounds, not fixed sleeps) ───────────────
    # The readiness wait returns as soon as the page goes quiet, so these are
    # caps that adapt: a static page returns in well under a second, a heavy
    # SPA is given room to keep working without a magic per-framework sleep.
    _PAGE_LOAD_TIMEOUT = 45
    _READY_HARD_CAP    = 12.0
    _READY_QUIET       = 0.45
    _READY_POLL        = 0.15
    # How much page text to retain per node (characters). Big enough to hold a
    # real document, capped so a multi-MB asset can't bloat memory/JSON.
    _TEXT_SNIPPET      = 8000

    # Generic network capture: wrap fetch() and XMLHttpRequest so every request
    # the page makes — method, URL, request body AND the response (status +
    # truncated body) — is recorded into window.__recon_net. The Performance API
    # only exposes URLs, so this is the only way to learn an endpoint's HTTP
    # method, its POST/PUT body params (e.g. a POST search with an `orderBy`
    # field) and the response it returned without re-sending the request (which
    # for a POST could have side effects, e.g. re-logging-in). Framework-
    # agnostic: it hooks the browser primitives, not any app code. Idempotent.
    _NET_CAPTURE_JS = r"""
    (function(){
      if (window.__recon_net_installed) return;
      window.__recon_net_installed = true;
      window.__recon_net = window.__recon_net || [];
      // Normalize any request-headers shape (Headers object / [[k,v]] / plain
      // object) into a plain {name: value} dict so the node can store the exact
      // headers the browser sent.
      function hdrObj(h){
        var out={};
        try{
          if(!h) return out;
          if(typeof h.forEach==='function' && typeof h.get==='function'){
            h.forEach(function(v,k){ out[k]=v; });            // Headers
          } else if(Array.isArray(h)){
            h.forEach(function(p){ if(p&&p.length>=2) out[p[0]]=p[1]; });
          } else if(typeof h==='object'){
            for(var k in h){ if(Object.prototype.hasOwnProperty.call(h,k)) out[k]=h[k]; }
          }
        }catch(e){}
        return out;
      }
      // Parse XHR getAllResponseHeaders() ("k: v\r\n…") into a dict.
      function parseRespHeaders(s){
        var out={};
        try{
          (s||'').trim().split(/[\r\n]+/).forEach(function(line){
            var i=line.indexOf(':');
            if(i>0) out[line.slice(0,i).trim()]=line.slice(i+1).trim();
          });
        }catch(e){}
        return out;
      }
      function rec(method, url, body, ct, reqHeaders){
        var o = {
          method:String(method||'GET').toUpperCase(),
          url:String(url||''),
          body:(typeof body==='string')?body.slice(0,8000):(body?'[binary]':''),
          ct:String(ct||''), status:null, respBody:'',
          reqHeaders:reqHeaders||{}, respHeaders:{} };
        try{
          if(!url) return o;
          window.__recon_net.push(o);
          if(window.__recon_net.length>800) window.__recon_net.shift();
        }catch(e){}
        return o;
      }
      var _f = window.fetch;
      if(_f){
        window.fetch = function(input, init){
          var o;
          try{
            var url=(typeof input==='string')?input:(input&&input.url);
            var m=(init&&init.method)||(input&&input.method)||'GET';
            var b=init&&init.body;
            var rh=hdrObj((init&&init.headers)||(input&&input.headers));
            var ct='';
            try{ ct = rh['Content-Type']||rh['content-type']||''; }catch(e){}
            o = rec(m,url,b,ct,rh);
          }catch(e){}
          var p = _f.apply(this, arguments);
          try{
            p.then(function(resp){
              try{
                if(o){ o.status=resp.status;
                  try{ resp.headers.forEach(function(v,k){ o.respHeaders[k]=v; }); }catch(e){}
                  resp.clone().text().then(function(t){
                    try{ o.respBody=(t||'').slice(0,12000); }catch(e){} },
                    function(){}); }
              }catch(e){}
              return resp;
            }, function(){});
          }catch(e){}
          return p;
        };
      }
      var _open = XMLHttpRequest.prototype.open;
      var _send = XMLHttpRequest.prototype.send;
      var _setH = XMLHttpRequest.prototype.setRequestHeader;
      XMLHttpRequest.prototype.open = function(method, url){
        this.__recon_m=method; this.__recon_u=url; this.__recon_ct=''; this.__recon_h={};
        return _open.apply(this, arguments);
      };
      XMLHttpRequest.prototype.setRequestHeader = function(k, v){
        try{
          this.__recon_h=this.__recon_h||{};
          this.__recon_h[k]=v;
          if(String(k).toLowerCase()==='content-type') this.__recon_ct=v;
        }catch(e){}
        return _setH.apply(this, arguments);
      };
      XMLHttpRequest.prototype.send = function(body){
        var o;
        try{ o = rec(this.__recon_m, this.__recon_u, body, this.__recon_ct, this.__recon_h||{}); }catch(e){}
        try{
          this.addEventListener('load', function(){
            try{ if(o){ o.status=this.status;
              o.respBody=(this.responseText||'').slice(0,12000);
              try{ o.respHeaders=parseRespHeaders(this.getAllResponseHeaders()); }catch(e){} } }catch(e){}
          });
        }catch(e){}
        return _send.apply(this, arguments);
      };
      // navigator.sendBeacon(url, data) — a fire-and-forget POST. Record it in
      // the same ring buffer (method POST), then hand off to the real impl.
      // Never throw into the page; always return the real sendBeacon's result.
      try{
        if(navigator && typeof navigator.sendBeacon==='function'){
          var _beacon = navigator.sendBeacon;
          navigator.sendBeacon = function(url, data){
            try{
              var b = data;
              // URLSearchParams / strings survive as readable text; other
              // shapes (Blob, FormData, ArrayBuffer) fall through to rec()'s
              // '[binary]' marker.
              if(data && typeof data!=='string'
                 && typeof URLSearchParams!=='undefined'
                 && data instanceof URLSearchParams){ b = data.toString(); }
              rec('POST', url, b, '', {});
            }catch(e){}
            return _beacon.apply(this, arguments);
          };
        }
      }catch(e){}
      // WebSocket / EventSource — realtime endpoints, invisible to fetch/XHR.
      // Record the URL on construction, then build the real object via
      // Reflect.construct so the prototype chain and `new` semantics are kept.
      // WebSocket uses ws:// / wss://, which the Python collector's http/https
      // scheme filter would drop, so the recorded URL's scheme is rewritten to
      // http(s) (host/path/query unchanged); method 'WS' keeps the signal.
      // EventSource is already http(s); method 'SSE'.
      try{
        if(typeof window.WebSocket!=='undefined' && typeof Proxy!=='undefined'){
          var _WS = window.WebSocket;
          window.WebSocket = new Proxy(_WS, {
            construct: function(target, args){
              try{
                var u=String((args&&args[0])||'');
                rec('WS', u.replace(/^ws(s?):\/\//i,'http$1://'), '', '', {});
              }catch(e){}
              return Reflect.construct(target, args);
            }
          });
        }
      }catch(e){}
      try{
        if(typeof window.EventSource!=='undefined' && typeof Proxy!=='undefined'){
          var _ES = window.EventSource;
          window.EventSource = new Proxy(_ES, {
            construct: function(target, args){
              try{ rec('SSE', (args&&args[0]), '', '', {}); }catch(e){}
              return Reflect.construct(target, args);
            }
          });
        }
      }catch(e){}
    })();
    """

    def __init__(self, on_node=None, on_status=None, on_done=None,
                 headless=True, max_clicks=25,
                 username='', password='', browser_geometry='', mode=None,
                 scope_pattern='', on_subdomain=None, subdomain_discovery=True,
                 auth_scan=False, auth_callback=None, host_auth=None,
                 whitelist=None, scan_type='browser', proxy=None, unsafe=False,
                 unsafe_cb=None, context=None, forced_user=None,
                 fuzz_words=None, fuzz_depth=1, fuzz_exts=(), fuzz_safety=None,
                 fuzz_mode='full', delay=None, fuzz_sub_words=None,
                 fuzz_targets=None):
        """Configure a scan run.

        Args:
            on_node: Callback invoked with each discovered SiteNode.
            on_status: Callback for human-readable status/log strings.
            on_done: Callback invoked once when the scan finishes.
            headless: Run the browser headless when True.
            max_clicks: Per-page budget for the interaction (click) step.
            username, password: Credentials for an auto-detected login form.
            browser_geometry: 'WxH+X+Y' to restore the browser window position.
            mode: Scan intensity name ('Stealth'/'Normal'/'Aggressive').
            scope_pattern: Optional glob/regex limiting which URLs are crawled.
            on_subdomain: Callback fired once per newly-seen in-scope sibling host.
            subdomain_discovery: Whether to report sibling hosts (primary scan
                only; per-subdomain sub-scans set this False to avoid recursion).
            auth_scan: Enable the authenticated-scan credential prompting flow.
            auth_callback: Blocking callback(node) returning a credential dict.
            host_auth: Shared host -> credential dict, so sub-scans reuse creds.
            whitelist: Optional SafePathList. Discovered non-GET endpoints
                whose path is allowlisted (default: read/query verbs) and not
                destructive are auto-probed (and their params recovered);
                everything else is surfaced un-sent for the Repeater. None = no
                whitelist (auto-probe every non-destructive non-GET path).
            scan_type: 'browser' (default) drives the Selenium crawl — navigate
                the target like a user. 'fuzzing' skips the browser entirely and
                runs only the path-wordlist fuzzing pass (directory/endpoint
                discovery, e.g. /images, /admin); it uses no whitelist and is
                paced by the intensity mode (throttled in Stealth, full-speed in
                Normal/Aggressive).
            fuzz_words: Root path wordlist for the fuzzing pass (see
                fuzz_words_from_text); None/empty = the built-in FUZZ_DIRS.
            fuzz_depth: Subfolder levels to combine the wordlist into (see fuzz_paths).
            fuzz_exts: Extensions tried on every wordlist path and file stem; empty
                = none on the paths, and the mode's own list on the stems.
            fuzz_mode: 'full' tries every subfolder combination; 'skip404' goes deeper
                only under paths that didn't answer 404 (see fuzz_paths).
            fuzz_safety: Optional SafePathList every discovery request of the
                Fuzzing scan type must pass (Manage fuzzer-scan ▸ Safety).
            fuzz_sub_words: Subdomain labels the Fuzzing scan brute-forces; None =
                the built-in SUBDOMAIN_WORDLIST, sliced by the intensity mode.
            fuzz_targets: What the Fuzzing scan type fuzzes, 'subdomain' and/or
                'directory' (see fuzz_targets_value); None = both.
        """
        self.on_node    = on_node
        self.on_status  = on_status
        self.on_done    = on_done
        self.on_subdomain = on_subdomain
        self.headless   = headless
        self.username   = username or ''
        self.password   = password or ''
        self.browser_geometry = browser_geometry or ''
        self.is_chrome  = False
        # ── Authenticated scan ──────────────────────────────────────────────
        # When auth_scan is on, hitting an auth wall (401 / login form) for a
        # not-yet-configured host pauses the scan and calls auth_callback(node)
        # to get a credential; it's cached per host in host_auth and injected
        # into every later request to that host. Session-only (never persisted).
        self.auth_scan  = bool(auth_scan)
        # 'browser' = Selenium crawl; 'fuzzing' = path-wordlist fuzzing only (no
        # browser, no whitelist), paced by the intensity mode.
        self.scan_type  = scan_type if scan_type in ('browser', 'fuzzing') else 'browser'
        # Root path wordlist for the fuzzing pass (user-set via Scan Settings ▸ Manage
        # fuzzer-scan; defaults to FUZZ_DIRS).
        self.fuzz_words = tuple(fuzz_words) if fuzz_words else FUZZ_DIRS
        self.fuzz_depth = fuzz_depth_value(fuzz_depth)
        self.fuzz_exts = fuzz_exts_value(fuzz_exts)
        self.fuzz_mode = fuzz_mode_value(fuzz_mode, 'full')
        self.fuzz_sub_words = tuple(fuzz_sub_words) if fuzz_sub_words else None
        self.fuzz_targets = fuzz_targets_value(fuzz_targets)
        self._probe_missing = set()     # normalised URLs a probe found don't exist
        self.fuzz_safety = fuzz_safety
        self.fuzz_blocked = 0           # requests the safety list stopped
        # Safe-path allowlist gating which non-GET endpoints are auto-probed.
        # None = auto-probe every non-destructive non-GET path (no whitelist).
        self.whitelist  = whitelist
        # Proxy ('host:port') the browser routes through so its traffic is
        # intercepted; None = direct. UNSAFE mode (intercept-driven full-surface
        # crawl): when on, the crawl interacts with EVERYTHING — no whitelist, no
        # destructive veto, no safe-click gating — like a user filling every field
        # and clicking every control; the user vets each request in the
        # interceptor. Scope (_in_scope) still applies. `unsafe` is read LIVE from
        # `unsafe_cb` (the proxy's intercept state) so toggling the proxy mid-scan
        # flips the crawl between full-surface (proxy on) and safe/heuristic (off);
        # the whitelist is kept (not nulled) so it re-applies when the proxy is off.
        self.proxy   = proxy or None
        self._unsafe_static = bool(unsafe)
        self._unsafe_cb     = unsafe_cb
        self.auth_callback = auth_callback
        # host -> credential descriptor {'type': str, ...fields}. Shared dict so
        # the app can pre-seed it and sub-scans reuse credentials entered once.
        self.host_auth  = host_auth if host_auth is not None else {}
        self.auth_asked = set()
        # Active Context + forced User (features #9/#8): the scanner authenticates
        # in-scope crawl/probe traffic as this identity (see _auth_for). None =
        # no context/force-user, leaving the auth-prompt flow unchanged.
        self.context     = context
        self.forced_user = forced_user
        # Scope filter (glob/regex). When set, the crawl only visits/records URLs
        # that match; empty = crawl everything in scope for the mode (default).
        self.scope_pattern = scope_pattern or ''
        self._scope_re = _compile_scope_pattern(self.scope_pattern)
        # Whether this scan enumerates sibling subdomains (primary scan only —
        # the per-subdomain scans it spawns set this False to avoid recursion).
        # A Fuzzing scan with Subdomain unticked stays on the entry host.
        self.subdomain_discovery = subdomain_discovery and not (
            self.scan_type == 'fuzzing' and 'subdomain' not in self.fuzz_targets)
        self.subs_seen: set = set()
        # host -> set of <a href> navigation URLs pointing at that sibling host.
        # Real, user-clickable links (not API/XHR), so the app can seed each
        # subdomain's sub-scan with actual pages instead of only the bare root —
        # a host whose '/' is a dead end / redirect still gets its real pages
        # crawled.
        self.sub_seeds: dict = {}
        self._entry_host = ''
        # Scan mode tunes pacing / interaction budget / settle caps. Unknown
        # names fall back to Normal; max_clicks from the mode overrides the arg.
        self.mode = mode if mode in SCAN_MODES else DEFAULT_SCAN_MODE
        m = SCAN_MODES[self.mode]
        self.max_clicks   = m['max_clicks']
        self.max_assets   = m['max_assets']
        # The Fuzzing scan type is pure content discovery (pages/files/APIs), so
        # it needs a much larger probe budget than a browser crawl. `assets` is
        # only an in-memory dedup set of attempted URLs (the graph still gets just
        # the hits), so a high cap is cheap; it scales with the intensity mode.
        if self.scan_type == 'fuzzing':
            self.max_assets = {'Stealth': 1200, 'Normal': 6000,
                               'Aggressive': 12000}.get(self.mode, 6000)
        self._page_delay  = m['page_delay']
        # An explicit per-request delay (seconds; Manage browser/fuzzer-scan)
        # overrides the mode's pacing with a fixed wait. None/0 keeps the mode's.
        if delay is not None and float(delay) > 0:
            self._page_delay = (float(delay), float(delay))
        self._mode_quiet  = m['ready_quiet']
        self._mode_hard_cap = m['ready_hard_cap']
        # Per-template query-variant cap (Stealth/Normal collapse the same-page
        # ?tab=/pagination/row-id explosion; Aggressive = None = unlimited).
        # _path_variants maps a path-key (URL minus query) → the set of distinct
        # query strings already crawled for it; _variant_capped_logged tracks
        # which paths we've already announced as capped (one log line each).
        self._query_variant_cap = m.get('query_variant_cap')
        self._path_variants: dict = {}
        self._variant_capped_logged: set = set()
        self.running    = False
        self.failed     = False
        self.stopped    = False
        self.driver     = None
        self.logged_in  = False
        self._login_tries = 0
        self.visited: set = set()
        self.assets: set = set()
        # API base path prefix(es) the app mounts its API under (e.g. '/api/v1'),
        # learned dynamically from the axios/fetch `baseURL` literal and from
        # observed live traffic — never hardcoded. Used to relocate API paths the
        # frontend writes *relative* to that base (a bare '/hosts/command/search'
        # is really '/api/v1/hosts/command/search').
        self.api_base_hints: set = set()
        # Full-URL API bases declared CROSS-HOST in app source — e.g.
        # axios.create({ baseURL: 'https://api.example.com/v1' }). Stored as
        # (scheme, host, prefix) so the relocation pass can target the real host
        # instead of the page host, but ONLY after the same scope check the crawl
        # uses everywhere (_host_in_scope) — never a third-party host.
        self.api_base_urls: set = set()
        # Root-relative endpoint paths mined from app source, keyed by path:
        # {path: {'method': str, 'params': {field: ''}}}. Re-emitted under each
        # detected base after the crawl, carrying any source-recovered body fields.
        self._mined_rel: dict = {}
        # Paginated request-model field sets mined from source object literals
        # (frozensets of keys for any literal carrying a page+size signature).
        # Used to enrich a confirmed search/list POST body with its *optional*
        # fields (orderBy, order, filters) that a validation error never names.
        self._page_models: set = set()
        # Auth/login forms already submitted with probe values this scan, so a
        # login gate that appears on several pages is only attempted once.
        self._probed_forms: set = set()
        self.base_domain = ''
                                     # discovery treats *.base_domain as in-scope
        self.shell_hash  = None
        self.last_browser_rect = ''
        self._initial_observed = []
        self._initial_url = ''
        self._ua = ''

    def _log(self, msg):
        """Forward a status/log line to the on_status callback, if one is set."""
        if self.on_status:
            self.on_status(msg)

    def _throttle(self):
        """Pace requests for stealth: sleep a randomised delay before a page
        load so the crawl stays under WAF / rate-limit thresholds. A no-op in
        modes whose page_delay is zero. Stays responsive to STOP."""
        lo, hi = self._page_delay
        if hi <= 0:
            return
        remaining = random.uniform(lo, hi)
        while remaining > 0 and self.running:
            time.sleep(min(0.2, remaining))
            remaining -= 0.2

    def _resolve_driver(self, browser):
        """Ask Selenium Manager for a driver that matches the installed browser,
        explicitly ignoring any driver already on PATH (--skip-driver-in-path).

        A stale system driver on PATH (e.g. an old distro geckodriver) otherwise
        shadows the correct version and breaks newer browsers; Selenium Manager
        only *warns* about the mismatch and uses the PATH one anyway. Returning
        the managed (auto-downloaded, version-matched) driver path here makes the
        scanner portable across machines without touching the system. Returns the
        driver path, or None to fall back to Selenium's default resolution."""
        try:
            from selenium.webdriver.common.selenium_manager import SeleniumManager
            out = SeleniumManager().binary_paths(
                ['--browser', browser, '--skip-driver-in-path'])
            path = (out or {}).get('driver_path') or ''
            if path and os.path.isfile(path):
                dbg_ok('driver auto-resolved', cat='scan', browser=browser)
                return path
        except Exception as e:
            dbg_exc('driver auto-resolve failed', cat='scan', browser=browser)
            self._log(f'Driver auto-resolve failed ({browser}): {e}')
        dbg_warn('driver auto-resolve returned nothing; falling back to default',
                 cat='scan', browser=browser)
        return None

    def _init_driver(self):
        """Start the WebDriver, preferring Chrome then falling back to Firefox.

        Chrome is tried first because its DevTools Protocol (CDP) lets an Auth
        scan inject auth headers into browser navigations/XHR, which Firefox via
        WebDriver cannot; on Firefox the Auth scan degrades to cookie/storage/
        login-form injection. Sets self.is_chrome and raises RuntimeError if no
        driver can be started."""
        self.is_chrome = False
        dbg_info('webdriver init: trying Chrome first', cat='scan',
                 headless=self.headless, proxied=bool(self.proxy))
        try:
            opts = ChromeOptions()
            if self.headless:
                opts.add_argument('--headless=new')
            # Headless Chrome advertises a "HeadlessChrome" token in
            # navigator.userAgent, which WAFs (CloudFront, Cloudflare, …)
            # fingerprint and block with a 403 on every request. Pin the same
            # clean UA the fingerprint probes use so the crawl isn't blocked.
            # When anonymisation is ON, fp_ua() is the random/manual UA; else the
            # clean default. --accept-lang matches it (Chrome client hints are
            # fixed up by the CDP override below, after the driver starts).
            opts.add_argument(f'--user-agent={fp_ua()}')
            if anon_enabled():
                opts.add_argument('--accept-lang=%s'
                                  % (anon_accept_language('en-US,en') or 'en-US,en'))
            opts.add_argument('--no-sandbox')
            opts.add_argument('--disable-dev-shm-usage')
            opts.add_argument('--ignore-certificate-errors')
            opts.add_argument('--mute-audio')
            # Route through the intercepting proxy when one is set, so the crawl's
            # browser traffic is intercepted (HTTPS works thanks to the cert-error
            # bypass above).
            if self.proxy:
                opts.add_argument(f'--proxy-server={self.proxy}')
            opts.set_capability('acceptInsecureCerts', True)
            drv = self._resolve_driver('chrome')
            service = ChromeService(executable_path=drv) if drv else None
            self.driver = webdriver.Chrome(options=opts, service=service)
            self.driver.set_page_load_timeout(self._PAGE_LOAD_TIMEOUT)
            self.is_chrome = True
            self._apply_browser_geometry()
            self._apply_anon_identity()         # UA + matching client hints (CDP)
            self._init_cdp()
            dbg_ok('Chrome WebDriver ready', cat='scan', managed_driver=bool(drv))
            self._log('Chrome WebDriver ready'
                      + (f' (chromedriver: {drv})' if drv else ''))
            return
        except Exception as e:
            dbg_exc('Chrome WebDriver unavailable; falling back to Firefox',
                    cat='scan')
            self._log(f'Chrome WebDriver unavailable: {e}')
        dbg_info('webdriver init: trying Firefox fallback', cat='scan',
                 headless=self.headless, proxied=bool(self.proxy))
        try:
            opts = FirefoxOptions()
            if self.headless:
                opts.add_argument('-headless')
            # Accept self-signed certs (common on internal/https targets)
            opts.set_capability('acceptInsecureCerts', True)
            # Anonymise: override the UA + Accept-Language (Firefox sends no
            # Sec-CH-UA client hints, so the identity stays consistent without
            # them). fp_ua() is the random/manual UA when ON.
            if anon_enabled():
                _au = anon_ua()
                if _au:
                    opts.set_preference('general.useragent.override', _au)
                _al = anon_accept_language()
                if _al:
                    opts.set_preference('intl.accept_languages', _al)
            # Route through the intercepting proxy when one is set.
            if self.proxy:
                phost, _, pport = self.proxy.partition(':')
                opts.set_preference('network.proxy.type', 1)
                opts.set_preference('network.proxy.http', phost or '127.0.0.1')
                opts.set_preference('network.proxy.http_port', int(pport or 8080))
                opts.set_preference('network.proxy.ssl', phost or '127.0.0.1')
                opts.set_preference('network.proxy.ssl_port', int(pport or 8080))
                opts.set_preference('network.proxy.allow_hijacking_localhost', True)
            # Mute the browser: the crawl loads/clicks pages that may autoplay
            # audio/video, which otherwise plays out of the user's speakers.
            opts.set_preference('media.volume_scale', '0.0')
            opts.set_preference('media.autoplay.default', 5)
            opts.set_preference('media.autoplay.blocking_policy', 2)
            drv = self._resolve_driver('firefox')
            service = FirefoxService(executable_path=drv) if drv else None
            self.driver = webdriver.Firefox(options=opts, service=service)
            self.driver.set_page_load_timeout(self._PAGE_LOAD_TIMEOUT)
            self._apply_browser_geometry()
            dbg_ok('Firefox WebDriver ready', cat='scan', managed_driver=bool(drv))
            self._log('Firefox WebDriver ready'
                      + (f' (geckodriver: {drv})' if drv else ''))
            if self.auth_scan:
                self._log('Note: Auth scan on Firefox can\'t inject headers into '
                          'browser navigation (no CDP) — cookie/token/login-form '
                          'auth still works; install Chrome for full coverage.')
        except Exception as e:
            dbg_err('no WebDriver available (Chrome and Firefox both failed)',
                    cat='scan', err=e)
            raise RuntimeError(f'No WebDriver available: {e}')

    def _apply_anon_identity(self):
        """Chrome only: push the anonymised identity (UA + matching client-hint
        metadata) via CDP so Sec-CH-UA* the browser emits match the spoofed UA —
        the --user-agent arg alone leaves Chrome's real version in the hints.
        No-op when anonymisation is OFF; best-effort (any CDP error is logged)."""
        try:
            params = anon_cdp_override()
        except Exception:
            dbg_exc('building anon CDP override', cat='scan')
            return
        if not params:
            return
        try:
            self.driver.execute_cdp_cmd('Network.setUserAgentOverride', params)
            dbg_ok('anon identity applied to browser (CDP)', cat='scan',
                   ua=params.get('userAgent', '')[:60])
        except Exception as e:
            dbg_warn('CDP user-agent override unavailable', cat='scan', err=e)

    def _init_cdp(self):
        """Enable the CDP Network domain on a Chrome driver so an Auth scan can
        inject per-host auth headers into browser-originated requests (Part 6
        wires the actual Fetch interception). No-op / best-effort otherwise."""
        if not self.is_chrome:
            dbg('CDP init skipped (not Chrome)', cat='scan')
            return
        # Install the net-capture hook via CDP so it runs on every new document
        # *before* the page's own bootstrap scripts, catching fetch/XHR/beacon
        # fired during early app startup (method + POST body) that the later
        # execute_script install in _wait_ready would miss. The hook's
        # __recon_net_installed guard makes that later execute_script a harmless
        # no-op on Chrome while it stays the primary install on Firefox (no CDP).
        # Chrome-only, best-effort: on older Chrome / CDP error, swallow and fall
        # back to the execute_script path so driver setup never aborts.
        try:
            self.driver.execute_cdp_cmd(
                'Page.addScriptToEvaluateOnNewDocument',
                {'source': self._NET_CAPTURE_JS})
            dbg_ok('CDP net-capture pre-install done', cat='scan')
        except Exception as e:
            dbg_warn('CDP pre-install of net capture unavailable', cat='scan', err=e)
            self._log(f'CDP pre-install of net capture unavailable: {e}')
        try:
            self.driver.execute_cdp_cmd('Network.enable', {})
            ch = custom_headers()               # user's "Add Headers" on every nav
            if ch:
                self.driver.execute_cdp_cmd('Network.setExtraHTTPHeaders',
                                            {'headers': ch})
            dbg_ok('CDP Network.enable done', cat='scan', extra_header_count=len(ch or {}))
        except Exception as e:
            dbg_warn('CDP enable failed (header injection unavailable)', cat='scan', err=e)
            self._log(f'CDP enable failed (header injection unavailable): {e}')

    def _apply_browser_geometry(self):
        """Position/resize the WebDriver window. If a previous run saved a
        geometry, restore it; otherwise default to fullscreen."""
        if self.headless:
            return
        try:
            m = re.match(r'^(\d+)x(\d+)([+-]\d+)([+-]\d+)$',
                         self.browser_geometry or '')
            if m:
                w, h, x, y = int(m[1]), int(m[2]), int(m[3]), int(m[4])
            else:
                dims = self.driver.execute_script(
                    "return [screen.availWidth || screen.width, "
                    " screen.availHeight || screen.height];")
                w, h = int(dims[0]), int(dims[1])
                x, y = 0, 0
            self.driver.set_window_position(x, y)
            self.driver.set_window_size(max(400, w), max(300, h))
        except Exception as e:
            dbg_warn('browser geometry apply failed', cat='scan', err=e)
            self._log(f'browser geometry error: {e}')

    def _wait_ready(self, max_wait=None, quiet=None):
        """Wait until the page is *actually* settled rather than sleeping a
        fixed amount. After document.readyState is 'complete', poll the live
        DOM size, the number of network resources the browser has fetched, and
        any in-flight jQuery XHRs, and return as soon as all of them hold steady
        for a short quiet window (network + DOM idle).

        This adapts to whatever is in front of it — a static page returns almost
        immediately, an Angular/Vue/React SPA is given as long as it keeps
        mutating or fetching — with a hard cap so a page that streams or
        long-polls forever can't stall the crawl. No per-framework constant."""
        drv = self.driver
        hard_cap   = self._mode_hard_cap if max_wait is None else max_wait
        need_quiet = self._mode_quiet    if quiet    is None else quiet
        # Install network capture as early as we can after navigation so we
        # record the methods/bodies of XHR/fetch the page fires while settling.
        self._install_net_capture()
        try:
            WebDriverWait(drv, min(15, hard_cap)).until(
                lambda d: d.execute_script('return document.readyState') == 'complete')
        except Exception:
            dbg_warn('readyState wait did not complete; proceeding', cat='scan')
        self._install_net_capture()
        # [DOM node count, completed-resource count, in-flight jQuery XHRs].
        # A resource only appears in the Performance list once it finishes, so a
        # stable count == the network has gone quiet; the DOM count covers
        # client-side rendering; jQuery.active catches libraries mid-request.
        probe = ("return [document.getElementsByTagName('*').length,"
                 " (window.performance && performance.getEntriesByType) ?"
                 "   performance.getEntriesByType('resource').length : 0,"
                 " (window.jQuery && window.jQuery.active) || 0];")
        deadline, last, quiet_since = time.time() + hard_cap, None, None
        while time.time() < deadline and self.running:
            try:
                snap = tuple(drv.execute_script(probe))
            except Exception:
                dbg_warn('settle probe failed; ending wait', cat='scan')
                break
            in_flight = snap[2] if len(snap) > 2 else 0
            if snap == last and not in_flight:
                if quiet_since is None:
                    quiet_since = time.time()
                elif time.time() - quiet_since >= need_quiet:
                    break
            else:
                quiet_since, last = None, snap
            time.sleep(self._READY_POLL)

    def _install_net_capture(self):
        """(Re)install the fetch/XHR instrumentation in the current document."""
        try:
            self.driver.execute_script(self._NET_CAPTURE_JS)
        except Exception:
            dbg_warn('net-capture script install failed', cat='scan')

    @staticmethod
    def _parse_body_params(body, ct):
        """Best-effort generic parse of a request body into a {name: value}
        map: JSON objects → top-level keys, form-encoded → fields. Works for
        any framework since it keys off the body shape / Content-Type."""
        body = (body or '').strip()
        if not body:
            return {}
        ctl = (ct or '').lower()
        if 'json' in ctl or body[:1] in '{[':
            try:
                j = json.loads(body)
                if isinstance(j, dict):
                    return {k: (v if isinstance(v, (str, int, float, bool))
                                else json.dumps(v, ensure_ascii=False))
                            for k, v in j.items()}
            except Exception:
                dbg('body JSON parse failed; trying form decode', cat='scan',
                    body_len=len(body))
        try:
            return {k: (v[0] if v else '')
                    for k, v in parse_qs(body, keep_blank_values=True).items()}
        except Exception:
            dbg_warn('body form parse failed', cat='scan', body_len=len(body))
            return {}

    def _same_site(self, host) -> bool:
        """In scope for discovery: the exact host or any subdomain that shares
        the target's registrable domain (api.example.com for app.example.com).
        Falls back to a permissive True if no base domain has been computed."""
        host = _host_only(host)
        if not host:
            return False
        base = self.base_domain
        if not base:
            return True
        return host == base or host.endswith('.' + base)

    def _host_in_scope(self, host) -> bool:
        """Whether a host is in scope. With NO scope pattern this is same-site
        (the entry's registrable domain). With a scope pattern set, the pattern is
        the authority — and it's matched against the host AND a representative root
        URL, so a host-style glob like '*.*brand*.com' broadens discovery to
        sibling-brand domains (e.g. a separate brand-app domain), not just the
        eTLD+1."""
        host = _host_only(host)
        if not host:
            return False
        if self._scope_re is None:
            return self._same_site(host)
        try:
            return bool(self._scope_re.match(host)
                        or self._scope_re.match('https://' + host)
                        or self._scope_re.match('https://' + host + '/'))
        except Exception:
            dbg_warn('host scope match failed; same-site fallback', cat='scan', host=host)
            return self._same_site(host)

    def _in_scope(self, url) -> bool:
        """Honour the user's scope glob/regex: when set, the crawl only visits and
        records matching URLs (matched against the full URL OR the host, so both
        URL-style and host-style globs work). Empty pattern = no restriction."""
        if self._scope_re is None:
            return True
        try:
            if self._scope_re.match(url):
                return True
            return self._host_in_scope(urlparse(url).netloc)
        except Exception:
            dbg_warn('url scope match failed; allowing', cat='scan')
            return True

    def _note_subdomain(self, host):
        """Report a newly-seen in-scope host (not the entry host) to the app via
        on_subdomain, once per host. With a scope set this can include sibling-
        brand domains; with no scope it's same-site only. Drives the multi-graph
        and the per-host scans the app spawns."""
        if not (self.subdomain_discovery and self.on_subdomain):
            return
        host = _host_only(host)
        if not host or host == self._entry_host or host in self.subs_seen:
            return
        if not self._host_in_scope(host):
            return
        self.subs_seen.add(host)
        dbg_info('subdomain discovered', cat='scan', host=host,
                 total=len(self.subs_seen))
        try:
            self.on_subdomain(host)
        except Exception:
            dbg_exc('on_subdomain callback failed', cat='scan', host=host)

    def _note_embedded_hosts(self, url):
        """Some URLs embed another URL in a query param (image optimizers like
        /_next/image?url=…, oembed, redirectors). Pull those out and report their
        hosts so an in-scope backend referenced only via such a param (e.g. a
        file-storage host behind the image proxy) still gets discovered."""
        if '?' not in (url or ''):
            return
        try:
            from urllib.parse import parse_qs, unquote
            qs = parse_qs(urlparse(url).query)
        except Exception:
            dbg_warn('embedded-host query parse failed', cat='scan')
            return
        for vals in qs.values():
            for v in vals:
                v = unquote(v or '')
                if v.startswith(('http://', 'https://')):
                    self._note_subdomain(urlparse(v).netloc)

    def _enumerate_subdomains_crtsh(self):
        """Aggressive-mode active enumeration: query crt.sh certificate
        transparency for *.base_domain and report each in-scope host. Best-effort
        — any failure (offline, rate-limited, bad JSON) is silently ignored."""
        base = self.base_domain
        if not base or not REQUESTS_AVAILABLE:
            dbg_warn('crt.sh enum skipped', cat='scan',
                     reason='no base' if not base else 'requests unavailable')
            return
        dbg_info('crt.sh certificate-transparency enum', cat='scan', base=base)
        try:
            _crt_h = {'User-Agent': 'Mozilla/5.0'}
            apply_anon(_crt_h)              # anonymise UA/client hints when ON
            r = requests.get('https://crt.sh/', params={'q': '%.' + base,
                             'output': 'json'}, timeout=15, headers=_crt_h)
            if r.status_code != 200:
                dbg_warn('crt.sh non-200', cat='scan', status=r.status_code)
                return
            data = r.json()
        except Exception:
            dbg_exc('crt.sh query failed', cat='scan', base=base)
            return
        found = set()
        for row in data or []:
            for name in str(row.get('name_value', '')).split('\n'):
                name = name.strip().lstrip('*.').lower()
                if name and '*' not in name:
                    found.add(name)
        dbg_ok('crt.sh enum complete', cat='scan', base=base, candidates=len(found))
        for host in sorted(found):
            if not self.running and self.driver is not None:
                break
            self._note_subdomain(host)

    def _fuzz_subdomains(self):
        """Fuzzing scan type's subdomain discovery: passive certificate-
        transparency (crt.sh, all modes — a single passive request) plus an active
        DNS brute-force of the subdomain wordlist (the user's from Manage
        fuzzer-scan, all of it; else SUBDOMAIN_WORDLIST, with breadth scaled by
        the intensity mode) against the registrable domain. Each host that resolves and is in
        scope is reported via _note_subdomain → the app spawns a Fuzzing sub-scan
        for it (so every discovered subdomain is itself fuzzed). Best-effort; runs
        once on the primary scan only (sub-scans set subdomain_discovery=False)."""
        if not (self.subdomain_discovery and self.on_subdomain):
            dbg('subdomain fuzz skipped (discovery off)', cat='scan')
            return
        base = self.base_domain
        if not base:
            dbg_warn('subdomain fuzz skipped (no base domain)', cat='scan')
            return
        dbg_info('subdomain fuzz start', cat='scan', base=base, mode=self.mode)
        # Passive recon first — one HTTP request, cheap and quiet enough for any
        # mode (Stealth is passive-only, and this is passive).
        try:
            self._enumerate_subdomains_crtsh()
        except Exception:
            dbg_exc('crt.sh enum wrapper failed', cat='scan')
        # Active DNS brute-force, mode-scaled. Resolution confirms the host exists
        # so we don't spawn scans against dead names. Without a delay the lookups
        # run SUBDOMAIN_DNS_WORKERS at a time (thousands of names, one by one,
        # would take minutes); with one, one at a time, paced.
        import socket
        words = self.fuzz_sub_words or \
            SUBDOMAIN_WORDLIST[:SUBDOMAIN_BRUTE_N.get(self.mode, len(SUBDOMAIN_WORDLIST))]
        self._log(f'Fuzz ({self.mode}): {len(words)} subdomain candidates on {base}')
        hosts = [h for h in (f'{w}.{base}' for w in words)
                 if h != self._entry_host and h not in self.subs_seen]

        def resolves(host):
            if not self.running:
                return False
            try:
                socket.getaddrinfo(host, None)
                return True
            except Exception:
                return False                   # doesn't resolve — skip

        paced = self._page_delay[1] > 0
        step = 1 if paced else SUBDOMAIN_DNS_WORKERS * 5
        with ThreadPoolExecutor(max_workers=1 if paced else SUBDOMAIN_DNS_WORKERS) as ex:
            for i in range(0, len(hosts), step):
                if not self.running:
                    break
                chunk = hosts[i:i + step]
                for host, ok in zip(chunk, ex.map(resolves, chunk)):
                    if ok and self.running:
                        self._throttle()       # respect the scan's pacing
                        self._note_subdomain(host)   # scope-checked inside

    def _collect_api_calls(self, domain) -> list:
        """Real requests the page made, read from the fetch/XHR instrumentation:
        method + URL + body params. Same-domain, non-asset only. De-duplicated
        on (method, url, body-param names)."""
        try:
            recs = self.driver.execute_script("return window.__recon_net || [];")
        except Exception:
            dbg_warn('reading captured net records failed', cat='scan')
            recs = []
        out, seen = [], set()
        cur = self.driver.current_url if self.driver else ''
        for r in recs or []:
            try:
                raw_url = r.get('url') or ''
                method = (r.get('method') or 'GET').upper()
            except Exception:
                dbg_warn('malformed captured net record skipped', cat='scan')
                continue
            pu = urlparse(urljoin(cur, raw_url))
            if pu.scheme not in ('http', 'https') or not self._host_in_scope(pu.netloc):
                continue
            self._note_subdomain(pu.netloc)
            self._note_embedded_hosts(pu.geturl())
            if (pu.path or '').lower().endswith(('.js', '.mjs', '.css', '.map',
                                                 '.png', '.jpg', '.svg', '.woff',
                                                 '.woff2', '.ico')):
                continue
            url = pu._replace(fragment='').geturl()
            params = self._parse_body_params(r.get('body', ''), r.get('ct', ''))
            key = (method, url.split('?', 1)[0], tuple(sorted(params)))
            if key in seen:
                continue
            seen.add(key)
            out.append({'method': method, 'url': url, 'params': params,
                        'body': r.get('body', ''), 'ct': r.get('ct', ''),
                        'status': r.get('status'), 'resp_body': r.get('respBody', ''),
                        'req_headers': r.get('reqHeaders') or {},
                        'resp_headers': r.get('respHeaders') or {}})
        if out:
            dbg_ok('passive API calls collected', cat='scan',
                   count=len(out), from_records=len(recs or []))
        return out

    # HTTP methods that are safe to replay automatically to capture a response.
    # Anything else (POST/PUT/PATCH/DELETE) is recorded as a request only, so we
    # never trigger a side effect the user didn't ask for — it can be fired from
    # the Repeater.
    _SAFE_REPLAY = ('GET', 'HEAD', 'OPTIONS')

    def _browser_ua(self) -> str:
        """The live browser's User-Agent, cached. Forbidden header the JS hook
        can't read, so it's rebuilt onto observed/replayed requests."""
        if not self._ua:
            try:
                self._ua = self.driver.execute_script('return navigator.userAgent')
            except Exception:
                dbg_warn('reading browser UA failed; using default', cat='scan')
                self._ua = 'Mozilla/5.0'
        return self._ua

    def _cookie_header(self, url) -> str:
        """Rebuild the Cookie header the browser sent for `url` from the live
        jar. The fetch/XHR instrumentation can't see Cookie (a forbidden header
        the browser sets itself), and get_cookies() includes HttpOnly cookies
        (read over CDP), so this is how observed requests stay reproducible in
        the Repeater. Scoped by cookie domain + path, as the browser does."""
        try:
            jar = self.driver.get_cookies()
        except Exception:
            dbg_warn('reading cookie jar failed', cat='scan')
            return ''
        pu = urlparse(url)
        host = (pu.hostname or '').lower()
        path = pu.path or '/'
        pairs = []
        for c in jar:
            dom = (c.get('domain') or '').lstrip('.').lower()
            if dom and not (host == dom or host.endswith('.' + dom)):
                continue
            cpath = c.get('path') or '/'
            if not path.startswith(cpath):
                continue
            name = c.get('name')
            if name:
                pairs.append(f"{name}={c.get('value', '')}")
        return '; '.join(pairs)

    def _auth_for(self, url):
        """The credential to authenticate `url` as, or None. An explicit per-host
        auth-scan prompt credential (host_auth) takes precedence; otherwise the
        active context / forced-user credential applies when `url` is in the
        context's scope (features #9/#8). No context AND no prompt → None, so the
        pre-existing behaviour is unchanged."""
        prompt = (self.host_auth.get(_host_only(urlparse(url).netloc))
                  if self.auth_scan else None)
        return select_context_credential(
            self.context, self.forced_user, url, host_cred=prompt)

    @staticmethod
    def _auth_mutations(cred):
        """Translate a credential descriptor into request mutations. Returns
        (headers_dict, cookie_str). 'form' / 'none' / None yield nothing here —
        form login is performed in the browser, not by header injection."""
        headers, cookie = {}, ''
        if not cred:
            return headers, cookie
        t = cred.get('type')
        if t == 'basic':
            import base64
            raw = f"{cred.get('username', '')}:{cred.get('password', '')}"
            headers['Authorization'] = 'Basic ' + base64.b64encode(
                raw.encode('utf-8', 'ignore')).decode('ascii')
        elif t == 'bearer':
            tok = cred.get('token', '').strip()
            if tok:
                headers['Authorization'] = ('Bearer ' + tok
                    if not tok.lower().startswith('bearer ') else tok)
        elif t == 'apikey':
            name = (cred.get('header') or 'X-API-Key').strip() or 'X-API-Key'
            headers[name] = cred.get('key', '')
        elif t == 'header':
            if cred.get('name', '').strip():
                headers[cred['name'].strip()] = cred.get('value', '')
        elif t == 'cookie':
            cookie = cred.get('cookie', '').strip()
        return headers, cookie

    @staticmethod
    def _is_auth_wall(node) -> bool:
        """A response that a credential could plausibly unlock: 401 always, or a
        403 that advertises an auth scheme (WWW-Authenticate). A bare 403 is left
        out — it's usually WAF/geo blocking, which no credential here fixes."""
        st = node.resp_status or node.status_code or 0
        if st == 401:
            return True
        if st == 403:
            return any(k.lower() == 'www-authenticate'
                       for k in (node.resp_headers or {}))
        return False

    def _maybe_prompt_auth(self, node, url, force=False) -> bool:
        """Authenticated scan: if `node`'s response is an auth wall (or force=True
        for a login form) for a host not yet configured, pause this scan thread
        and prompt the user once for that host. Stores the credential in
        host_auth and returns True if the caller should re-capture the request.
        One prompt per host (tracked in auth_asked), reused for every later
        request to that host."""
        if not (self.auth_scan and self.auth_callback and self.running):
            return False
        host = _host_only(urlparse(url).netloc)
        if not host or host in self.auth_asked or host in self.host_auth:
            return False
        if not (force or self._is_auth_wall(node)):
            return False
        self.auth_asked.add(host)
        dbg_info('auth wall; pausing to prompt for credentials', cat='scan',
                 host=host, status=node.resp_status or node.status_code, forced=force)
        self._log(f'Auth wall on {host} (HTTP '
                  f'{node.resp_status or node.status_code}) — prompting for '
                  f'credentials …')
        try:
            cred = self.auth_callback(node)
        except Exception as e:
            dbg_exc('auth prompt callback failed', cat='scan', host=host)
            self._log(f'Auth prompt error: {e}')
            return False
        if not cred or cred.get('type') in (None, 'none'):
            dbg_warn('no credential set; continuing unauthenticated', cat='scan', host=host)
            self._log(f'No credential set for {host} — continuing unauthenticated.')
            return False
        self.host_auth[host] = cred
        if cred.get('type') == 'form':
            # Form login is performed in the browser, not by header injection.
            self.username = cred.get('username', '')
            self.password = cred.get('password', '')
            self.logged_in = False
            self._login_tries = 0
            try:
                self._try_login()
            except Exception:
                dbg_exc('form login after auth prompt failed', cat='scan', host=host)
        self._apply_browser_auth(host)
        dbg_ok('credential set for host', cat='scan', host=host, kind=cred.get('type'))
        self._log(f'Credential set for {host} ({cred.get("type")}).')
        return True

    def _apply_browser_auth(self, host):
        """Apply a host's credential to the live browser so top-level navigations
        (not just the requests-path) are authenticated. Only acts for THIS scan's
        own host — sibling hosts are authenticated by their own sub-scan, whose
        driver is actually on that host. Cookie → live jar; bearer/apikey/header
        → CDP header injection (Chrome only).

        Note: CDP setExtraHTTPHeaders applies to every request the page makes,
        so a header can also reach third-party subresources embedded in this
        host's pages (analytics/CDN). It never crosses to a *different* host,
        because each scan instance crawls exactly one host."""
        if host != self._entry_host or not self.driver:
            return
        cred = self.host_auth.get(host)
        if not cred:
            return
        t = cred.get('type')
        if t == 'cookie':
            for part in cred.get('cookie', '').split(';'):
                if '=' in part:
                    name, _, val = part.strip().partition('=')
                    try:
                        self.driver.add_cookie({'name': name, 'value': val})
                    except Exception:
                        dbg_warn('applying auth cookie to browser failed', cat='scan', host=host)
        elif t in ('bearer', 'apikey', 'header'):
            headers, _ = self._auth_mutations(cred)
            # setExtraHTTPHeaders REPLACES the whole set, so re-merge the user's
            # custom headers with the auth header(s) here.
            headers = {**custom_headers(), **headers}
            if self.is_chrome and headers:
                try:
                    self.driver.execute_cdp_cmd('Network.setExtraHTTPHeaders',
                                                {'headers': headers})
                    dbg_ok('CDP auth header injection applied', cat='scan',
                           host=host, header_count=len(headers))
                    self._log(f'CDP: injecting auth header(s) into browser '
                              f'navigation for {host}.')
                except Exception as e:
                    dbg_exc('CDP header injection failed', cat='scan', host=host)
                    self._log(f'CDP header injection failed: {e}')
            elif headers:
                self._log('Browser-navigation header injection needs Chrome '
                          '(CDP) — install Chrome for it; the requests/probe '
                          'path is authenticated regardless.')
        # 'form' is already applied via the browser login in _maybe_prompt_auth.

    def _replay(self, node: SiteNode, method, url, body='', ct='', extra_headers=None):
        """Replay a request with the browser's cookies/UA and record the raw
        request + response onto the node. Fragments are dropped (never sent).
        extra_headers carries app-set headers observed on the original request
        (e.g. Authorization) so the re-send reproduces it faithfully."""
        if not REQUESTS_AVAILABLE:
            return
        method = (method or 'GET').upper()
        # Never auto-send a state-changing (non-GET) request that is either
        # destructive (delete/exec/credential op / DELETE method) or outside the
        # safe-path whitelist. GET/HEAD reads are always permitted. The withheld
        # request is still surfaced on the node (request + response panes) so the
        # path is visible in the inspector and can be fired from the Repeater.
        if method not in ('GET', 'HEAD') and not self.unsafe:
            # An exact (non-glob) whitelist entry overrides the destructive veto.
            explicit = (self.whitelist is not None
                        and self.whitelist.is_explicit(url))
            destructive = self._is_destructive_send(url, method) and not explicit
            blocked = destructive or not self._interaction_allowed(url)
            if blocked:
                pu = urlparse(url)
                path = (pu.path or '/') + (('?' + pu.query) if pu.query else '')
                node.probe_state = 'unsent'
                node.req_method  = method
                node.req_url     = url
                node.req_body    = body or node.req_body or ''
                if ct:
                    node.content_type = ct
                if extra_headers and not node.req_headers:
                    node.req_headers = dict(extra_headers)
                node.status_code = None
                node.resp_status = None
                reason = (f'{method} {path} names a state-changing / destructive '
                          'action' if destructive else
                          f'{method} {path} is outside the safe-path whitelist '
                          '(whitelist is ON)')
                node.resp_body = (
                    f'Withheld — {reason}.\nThe request is shown here for review; '
                    'nothing was sent. Edit and send it from the Repeater to test '
                    'it' + ('' if destructive else
                            ', or add the path in Scan Settings ▸ Manage browser-scan') + '.')
                dbg_warn('non-GET replay withheld', cat='scan', method=method,
                         path_len=len(path),
                         why='destructive' if destructive else 'not in whitelist')
                self._log(f'  {method} withheld '
                          f'({"destructive" if destructive else "not in whitelist"})'
                          f': {url[:64]}')
                return
        target = urlparse(url)._replace(fragment='').geturl()
        sess = requests.Session()
        if self.username or self.password:
            sess.auth = (self.username, self.password)
        try:
            for c in self.driver.get_cookies():
                sess.cookies.set(c.get('name'), c.get('value'),
                                 domain=c.get('domain'), path=c.get('path', '/'))
        except Exception:
            dbg_warn('copying browser cookies into replay session failed', cat='scan')
        headers = {'User-Agent': self._browser_ua(),
                   'Accept': 'text/html,application/xhtml+xml,*/*'}
        if ct:
            headers['Content-Type'] = ct
        # Overlay the observed app headers; skip ones requests/urllib must own or
        # the session already provides (Cookie comes from the jar above).
        for k, v in (extra_headers or {}).items():
            if k.lower() not in ('host', 'content-length', 'connection',
                                  'accept-encoding', 'cookie'):
                headers[k] = v
        # Authenticated scan: overlay the host's stored credential (wins over the
        # observed headers). Covers probes, mined endpoints and page captures —
        # everything that flows through _replay.
        ah, acookie = self._auth_mutations(self._auth_for(url))
        for k, v in ah.items():
            headers[k] = v
        if acookie:
            existing = next((h for h in headers if h.lower() == 'cookie'), None)
            headers[existing or 'Cookie'] = (
                f"{headers[existing]}; {acookie}" if existing else acookie)
        apply_anon(headers)                     # anonymise UA/client hints when ON
        inject_custom_headers(headers)          # user's "Add Headers" on every replay
        data = body if (body and method not in ('GET', 'HEAD')) else None
        # Transport-level auth for NTLM / mTLS (feature #8): an auth handler, a
        # client cert and/or a CA bundle. A credential problem (e.g. NTLM without
        # requests_ntlm) is logged and the request proceeds unauthenticated.
        akw = auth_requests_kwargs(self._auth_for(url))
        if akw.get('_auth_error'):
            self._log(f'  auth: {akw["_auth_error"]} — sending unauthenticated')
        if akw.get('_auth_warn'):
            self._log(f'  auth: {akw["_auth_warn"]}')
        akw = _clean_auth_kwargs(akw)
        send_kwargs = {'timeout': 20, 'verify': False, 'allow_redirects': False}
        send_kwargs.update(akw)                 # may set auth / cert / verify
        try:
            r = sess.request(method, target, headers=headers, data=data,
                             **send_kwargs)
        except Exception as e:
            # The request never produced a response (DNS/connect/timeout/TLS).
            # Mark it as a transport error rather than leaving a bare None status
            # that looks identical to an unsent or never-probed node.
            dbg_exc('replay request transport error', cat='scan', method=method)
            self._log(f'http capture error: {e}')
            node.probe_state = 'error'
            node.error_reason = f'{type(e).__name__}: {e}'
            node.req_method = node.req_method or method
            node.req_url = node.req_url or target
            return
        dbg('replay sent', cat='scan', method=method, status=r.status_code)
        node.probe_state = 'ok'
        node.error_reason = ''
        node.req_method  = r.request.method
        node.req_url     = r.request.url
        node.req_headers = dict(r.request.headers)
        if r.request.body:
            node.req_body = (r.request.body if isinstance(r.request.body, str)
                             else '[binary]')
        node.resp_status = r.status_code
        node.resp_reason = r.reason
        node.resp_headers = dict(r.headers)
        node.resp_body   = r.text[:12000]
        node.status_code = r.status_code
        node.content_type = r.headers.get('Content-Type', '')
        node.headers = dict(r.headers)
        # Keep the RAW bytes of a media response — image/GIF/audio/video, by
        # Content-Type or magic bytes (r.text is a lossy, truncated text decode) —
        # so the media viewer can render/play it. Also keep them for a leaked
        # .git/index (DIRC binary) so feature-#6 VCS discovery can parse its
        # tracked-file list from the exact bytes.
        try:
            is_git_index = node.url.lower().rstrip('/').endswith('/.git/index')
            if is_git_index and len(r.content) <= 8_000_000:
                node.resp_bytes = r.content
            else:
                node.resp_bytes = media_record_fields(
                    node.content_type, r.content).get('resp_bytes')
        except Exception:
            dbg_warn('keeping raw response bytes failed', cat='scan')

    def _capture_http(self, node: SiteNode, url):
        """Capture the GET request/response that produced a page/script node."""
        self._replay(node, 'GET', url)

    def _capture_observed(self, node: SiteNode, rec: dict):
        """Populate a node from a request observed in live traffic: set its
        method, URL, query params (data in: GET) and body params (data in:
        POST/PUT/…). Use the response captured live when we have it; otherwise
        replay safe methods only — never auto-replay a POST/PUT/… so we don't
        trigger a side effect (e.g. re-logging-in and invalidating the session)."""
        method = (rec.get('method') or 'GET').upper()
        url = rec['url']
        pu = urlparse(url)
        if pu.query:
            node.get_params = parse_qs(pu.query, keep_blank_values=True)
        body_params = rec.get('params') or {}
        if method in ('GET', 'HEAD'):
            for k, v in body_params.items():
                node.get_params.setdefault(k, v if isinstance(v, list) else [v])
        else:
            node.post_params = {k: (v if isinstance(v, list) else [v])
                                for k, v in body_params.items()}
        node.req_method = method
        node.req_url = url
        node.req_body = rec.get('body', '') or ''
        node.req_headers = dict(rec.get('req_headers') or {})
        live_status = rec.get('status')
        if live_status is not None:
            # Response the browser actually received — no re-send needed.
            node.probe_state = 'ok'
            node.status_code = live_status
            node.resp_status = live_status
            node.resp_reason = ''
            node.resp_body = rec.get('resp_body', '') or ''
            node.resp_headers = dict(rec.get('resp_headers') or {})
            # Content type from the *response* (rec['ct'] is the request's CT,
            # usually empty for GET); fall back to it when the header is absent.
            node.content_type = next(
                (v for k, v in node.resp_headers.items()
                 if k.lower() == 'content-type'), '') or (rec.get('ct', '') or '')
        elif method in ('GET', 'HEAD') and self._holds_back_get(url):
            # GET/HEAD whose path names a session-kill / job-trigger op: surface
            # it but don't auto-send (some apps execute these on GET). OPTIONS is
            # non-executing, so it stays in the replay branch below.
            self._seed_unsafe_get(node)
            node.content_type = (rec.get('ct', '') or '')
        elif method in self._SAFE_REPLAY:
            self._replay(node, method, url, ct=rec.get('ct', ''),
                         extra_headers=rec.get('req_headers'))
        else:
            node.probe_state = 'unsent'
            node.status_code = None
            node.content_type = (rec.get('ct', '') or '')
            node.resp_status = None
            src = ('observed in live traffic' if rec.get('observed')
                   else 'discovered from a spec/source — body seeded as a template')
            node.resp_body = (f'({method} endpoint {src}; not auto-sent to avoid '
                              f'side effects. Edit the body and send it from the '
                              f'Repeater to test it.)')
        # Cookie/User-Agent are forbidden headers the browser hides from
        # fetch/XHR, so the observed request headers lack them; rebuild from the
        # live session so the stored request reproduces in the Repeater. (The
        # safe-replay branch already gets them from _replay's requests session.)
        if not any(k.lower() == 'cookie' for k in node.req_headers):
            ck = self._cookie_header(url)
            if ck:
                node.req_headers['Cookie'] = ck
        if not any(k.lower() == 'user-agent' for k in node.req_headers):
            node.req_headers['User-Agent'] = self._browser_ua()

    def _extract(self, url, parent_url) -> SiteNode:
        """Capture page metadata, text and forms from the live rendered DOM."""
        node = SiteNode(url, parent_url=parent_url)
        try:
            node.title = self.driver.title
            html = self.driver.page_source
            node.raw_html = html

            parsed = urlparse(url)
            if parsed.query:
                node.get_params = parse_qs(parsed.query, keep_blank_values=True)
            if parsed.fragment.startswith(('/', '!')):
                node.node_type = 'page'
            else:
                last = (parsed.path or '/').rstrip('/').rsplit('/', 1)[-1].lower()
                ext = '.' + last.rsplit('.', 1)[-1] if '.' in last else ''
                if not ext or ext in PAGE_EXT:
                    node.node_type = 'page'
                else:
                    node.node_type = 'file'
            # Endpoint that performs a redirect (open-redirect-style handlers).
            if 'redirect' in (parsed.path or '').lower():
                node.node_type = 'redirect'

            if BS4_AVAILABLE:
                soup = BeautifulSoup(html, 'html.parser')
                node.text_content = soup.get_text(separator='\n', strip=True)[:self._TEXT_SNIPPET]
                # '<button name=...>' is a real submit discriminator (which
                # named button was pressed), so it joins input/textarea/select.
                _FIELDS = ['input', 'textarea', 'select', 'button']
                forms = []
                for form in soup.find_all('form'):
                    forms.append({
                        'action': urljoin(url, form.get('action', '')),
                        'method': form.get('method', 'get').upper(),
                        'inputs': [
                            {'name': i.get('name', ''), 'type': i.get('type', 'text')}
                            for i in form.find_all(_FIELDS)
                            if i.get('name')
                        ],
                    })
                # Named fields OUTSIDE any <form> (old pages often JS-submit
                # standalone inputs or carry hidden tokens with no form). Surface
                # them as one self-submitting pseudo-form so their names become
                # attack surface instead of being lost.
                orphans = [i for i in soup.find_all(_FIELDS)
                           if i.get('name') and i.find_parent('form') is None]
                if orphans:
                    forms.append({
                        'action': url, 'method': 'GET', 'orphan': True,
                        'inputs': [{'name': i.get('name', ''),
                                    'type': i.get('type', 'text')} for i in orphans],
                    })
                node.forms = forms
            else:
                node.text_content = re.sub(r'<[^>]+>', ' ', html)[:self._TEXT_SNIPPET]
        except Exception as e:
            dbg_exc('page extract failed', cat='scan')
            self._log(f'Extract error on {url}: {e}')
        return node

    # How deep to descend into nested <frame>/<iframe> documents when collecting
    # links. Old frameset sites keep their whole navigation one frame down; a
    # small cap covers them without risking a pathological nesting loop.
    _MAX_FRAME_DEPTH = 4

    def _collect_links(self, base_url, domain) -> set:
        """Read every navigable URL from the live DOM: <a href> and <area href>
        (image maps), plus each <frame>/<iframe> src AND the links inside those
        frame documents. A classic frameset keeps its whole menu in a child
        frame, which Selenium only sees after switch_to.frame — without this the
        crawl finds nothing but the frameset shell. SPA hash routes are kept."""
        links = set()
        self._collect_context_links(base_url, domain, links)
        # Descend into frames/iframes to reach a frameset's menu frame.
        try:
            self._collect_frame_links(base_url, domain, links, 0)
        except Exception as e:
            dbg_warn('frame link scan failed', cat='scan', err=e)
            self._log(f'frame link scan error: {e}')
        finally:
            # Always leave the driver on the top document, whatever happened.
            try:
                self.driver.switch_to.default_content()
            except Exception:
                dbg_warn('switch to default content failed', cat='scan')
        # Raw-HTML hints the live DOM doesn't expose as clickable <a>: a
        # meta-refresh redirect (classic splash page) and inline JS navigation
        # (onclick="location.href='…'"). Cheap regex over the already-rendered
        # source; every target still passes the normal scope/destructive filter.
        self._collect_html_hints(base_url, domain, links)
        dbg('links collected from page', cat='scan', count=len(links))
        return links

    def _reharvest_links_if_unmoved(self, base_url, domain, before_norm) -> set:
        """Second <a href> harvest, run AFTER the per-page interaction passes
        (_collect_clickable_routes / _interact). The first _collect_links above
        takes a single DOM snapshot BEFORE interaction, so conditionally-rendered
        content (inactive tab panels, modals opened by a click, rows revealed by
        the scroll/generic-click passes) — and the <a href> links inside it — is
        not yet in the DOM and is missed. Re-reading the live DOM now picks it up.

        STRICTLY guarded against mis-attribution: an interaction may have
        navigated the browser away (a click that routed; a generic-click pass
        whose driver.back() didn't perfectly restore). Re-collecting then would
        wrongly hang another page's links on this node. So we re-collect ONLY
        when the live current_url still normalises to `before_norm` (the page the
        first harvest read); on ANY mismatch — different host, path, query or SPA
        route — we return an empty set and skip the re-scan entirely.

        Navigation-safe and cheap: _collect_links only READS the DOM (a[href] /
        area[href] / frame links + page-source hints), never calls driver.get /
        back / click and never re-runs _interact, and every href it returns has
        already passed _consider_link's scope + destructive filter. Never raises:
        any failure yields no extra links so the crawl of the page continues."""
        try:
            if self._norm(self.driver.current_url or '') != before_norm:
                return set()
            return self._collect_links(base_url, domain)
        except Exception as e:
            dbg_warn('post-interaction link re-scan skipped', cat='scan', err=e)
            self._log(f'post-interaction link re-scan skipped: {e}')
            return set()

    # <meta http-equiv="refresh" content="N; url=TARGET"> — the url= part.
    _META_REFRESH_RE = re.compile(
        r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]*'
        r'content\s*=\s*["\']([^"\']+)["\']', re.I)
    _REFRESH_URL_RE = re.compile(r'url\s*=\s*["\']?([^"\';]+)', re.I)
    # Inline JS navigation: window.location/​location.href/​replace/​assign = '…'
    # and window.open('…'). Only single/double-quoted string literals are taken.
    _JS_NAV_RE = re.compile(
        r'(?:window\.location(?:\.href|\.replace|\.assign)?|location\.href'
        r'|location\.replace|location\.assign|location|window\.open)\s*'
        r'(?:=|\()\s*["\']([^"\']+)["\']', re.I)

    def _collect_html_hints(self, base_url, domain, links):
        """Add navigation the live DOM hides: meta-refresh targets and inline JS
        location/window.open string literals, parsed from the page source."""
        try:
            html = self.driver.page_source or ''
        except Exception:
            dbg_warn('reading page source for html hints failed', cat='scan')
            return
        for m in self._META_REFRESH_RE.finditer(html):
            um = self._REFRESH_URL_RE.search(m.group(1))
            if um:
                self._consider_link(um.group(1).strip(), base_url, domain, links)
        for m in self._JS_NAV_RE.finditer(html):
            self._consider_link(m.group(1).strip(), base_url, domain, links)

    def _collect_context_links(self, base_url, domain, links):
        """Collect a[href] / area[href] navigation plus frame|iframe[src] from
        the CURRENT frame context into `links` (applying the same scope,
        destructive and sub-host rules as top-level <a href>)."""
        for tag, attr in (('a', 'href'), ('area', 'href'),
                          ('frame', 'src'), ('iframe', 'src')):
            try:
                els = self.driver.find_elements(By.TAG_NAME, tag)
            except Exception:
                dbg_warn('find_elements failed for tag; skipping', cat='scan', kind=tag)
                continue
            for el in els:
                try:
                    href = el.get_attribute(attr)
                except Exception:
                    # Stale element in a per-element loop (potentially many) —
                    # swallow silently to avoid flooding the log.
                    continue
                self._consider_link(href, base_url, domain, links)

    def _consider_link(self, href, base_url, domain, links):
        """Filter one discovered href/src and, if it is an in-scope navigable
        URL, add it to `links`. get_attribute already returns an ABSOLUTE URL
        resolved against the (frame) document's own base, so relative hrefs in a
        child frame resolve correctly; base_url is only a fallback."""
        if not href:
            return
        href = href.strip()
        if href.lower().startswith(('mailto:', 'tel:', 'javascript:')):
            return
        full = urljoin(base_url, href)
        pu = urlparse(full)
        if pu.scheme not in ('http', 'https'):
            return
        self._note_embedded_hosts(full)
        # Compare HOSTS (case-folded, port/IPv6-bracket stripped), not raw
        # netlocs: an entry of 'Example.com' or ':80' must not make the site's
        # own lowercase/implicit-port links look like a different host.
        if _host_only(pu.netloc) != _host_only(domain):
            # A link to another in-scope host — report it so the app can spin up
            # its own graph/scan; not crawled by this pass. Keep the full URL as
            # a seed for that host's sub-scan: it's a real navigation target
            # (what a user would click), so the sub-scan can start there even if
            # the host's bare '/' is a dead end.
            sub_host = _host_only(pu.netloc)
            if (sub_host and sub_host != self._entry_host
                    and self._host_in_scope(sub_host)):
                seeds = self.sub_seeds.setdefault(sub_host, set())
                if len(seeds) < 40:
                    seeds.add(pu._replace(fragment='').geturl())
            self._note_subdomain(pu.netloc)
            return
        # drop in-page anchors (#section) but keep SPA routes (#/route)
        if pu.fragment and not pu.fragment.startswith(('/', '!')):
            full = pu._replace(fragment='').geturl()
        if not self._in_scope(full):
            return
        # A link to a destructive action (Logout / Delete / …) is recorded but
        # never navigated to — a careful user wouldn't click it, and the
        # navigation would be a real GET with a side effect. In unsafe (intercept)
        # mode we follow it anyway: the user vets each request in the interceptor.
        if not self.unsafe and self._is_destructive_link(full):
            self._record_unsafe_link(full, base_url)
            return
        links.add(full)

    def _collect_frame_links(self, base_url, domain, links, depth):
        """Recursively switch into each <frame>/<iframe> of the CURRENT context,
        collect its links, then step back out. Frames are re-found on every
        iteration because switching invalidates earlier element references."""
        if depth >= self._MAX_FRAME_DEPTH:
            return
        try:
            count = len(self.driver.find_elements(By.CSS_SELECTOR, 'frame, iframe'))
        except Exception:
            dbg_warn('enumerating frames failed', cat='scan', depth=depth)
            return
        for i in range(count):
            try:
                frames = self.driver.find_elements(By.CSS_SELECTOR, 'frame, iframe')
                if i >= len(frames):
                    break
                self.driver.switch_to.frame(frames[i])
            except Exception:
                # Cross-origin or stale frame: can't enter it, skip to the next.
                dbg('cannot enter frame (cross-origin/stale); skipping',
                    cat='scan', depth=depth, i=i)
                continue
            try:
                self._collect_context_links(base_url, domain, links)
                self._collect_frame_links(base_url, domain, links, depth + 1)
            except Exception:
                dbg_warn('collecting links inside frame failed', cat='scan', depth=depth)
            finally:
                try:
                    self.driver.switch_to.parent_frame()
                except Exception:
                    # Lost the context entirely: reset to the top and give up on
                    # this level so we never loop in a detached frame.
                    dbg_warn('lost frame context; resetting to top', cat='scan', depth=depth)
                    try:
                        self.driver.switch_to.default_content()
                    except Exception:
                        dbg_warn('reset to default content failed', cat='scan')
                    return

    def _record_unsafe_link(self, url, parent_url):
        """Record a destructive <a href> (Logout / Delete / …) as a discovered
        node without navigating to it, so it's surfaced for manual testing while
        its side-effecting GET is never auto-fired. Deduped against seen URLs and
        bounded by the asset cap."""
        norm = self._norm(url)
        if (norm in self.visited or norm in self.assets
                or len(self.assets) >= self.max_assets):
            return
        self.assets.add(norm)
        node = SiteNode(url, node_type='page', parent_url=parent_url)
        pu = urlparse(url)
        if pu.query:
            node.get_params = parse_qs(pu.query, keep_blank_values=True)
        self._seed_unsafe_get(node)
        node.scanned = True
        self._log(f'  Link seeded (destructive, not visited): {url[:64]}')
        if self.on_node:
            self.on_node(node)

    @property
    def unsafe(self) -> bool:
        """Live full-surface flag. Reads `unsafe_cb` (the proxy's intercept state)
        each time so toggling the proxy mid-scan flips the crawl between
        full-surface (proxy ON) and safe/heuristic (proxy OFF); falls back to the
        value fixed at scan start when no callback is wired."""
        cb = self._unsafe_cb
        if cb is not None:
            try:
                return bool(cb())
            except Exception:
                pass
        return self._unsafe_static

    def _interaction_allowed(self, url) -> bool:
        """Whether a state-changing interaction with `url` is permitted. UNSAFE
        (proxy on) → always allowed (full surface). Otherwise gated by the
        safe-path whitelist; always True when no whitelist is configured. Passive
        GET navigation is never gated by this."""
        if self.unsafe:
            return True
        wl = self.whitelist
        if wl is None or not getattr(wl, 'enabled', False):
            return True
        return wl.allows(url)

    def _collect_clickable_routes(self, domain) -> set:
        """User-like discovery: click SPA nav items that have no <a href> and
        record any route change. Destructive-looking controls are skipped (by
        label). Navigation is exploration, so it isn't whitelist-gated — the
        whitelist governs auto-sent non-GET requests, not link/route clicking."""
        routes = set()
        if self.max_clicks <= 0:
            return routes
        selectors = [
            '.el-menu-item', '.el-sub-menu__title', '.el-submenu__title',
            '[role="menuitem"]', '[role="link"]', '.menu-item', '.nav-item',
            '.sidebar li', 'aside li', 'nav li',
        ]
        # Gather unique visible labels of nav candidates
        labels, seen = [], set()
        for sel in selectors:
            try:
                els = self.driver.find_elements(By.CSS_SELECTOR, sel)
            except Exception:
                continue
            for el in els:
                try:
                    if not el.is_displayed():
                        continue
                    txt = (el.text or '').strip().split('\n')[0]
                except Exception:
                    continue
                if not txt or txt in seen:
                    continue
                if not self.unsafe and any(d in txt.lower() for d in DESTRUCTIVE):
                    continue
                seen.add(txt)
                labels.append((sel, txt))
                if len(labels) >= self.max_clicks:
                    break
            if len(labels) >= self.max_clicks:
                break

        for sel, txt in labels:
            if not self.running:
                break
            try:
                target_el = None
                for el in self.driver.find_elements(By.CSS_SELECTOR, sel):
                    try:
                        if el.is_displayed() and (el.text or '').strip().split('\n')[0] == txt:
                            target_el = el
                            break
                    except Exception:
                        continue
                if target_el is None:
                    continue
                before = self.driver.current_url
                self.driver.execute_script('arguments[0].click();', target_el)
                self._wait_ready(max_wait=6)
                after = self.driver.current_url
                if after != before and \
                        _host_only(urlparse(after).netloc) == _host_only(domain):
                    routes.add(after)
                    self._log(f'  clicked "{txt[:24]}" -> {after[:55]}')
            except Exception:
                continue
        # Generic JS-nav containers (list rows / cards / tiles with an onClick
        # handler and no <a href>) — the biggest SPA coverage gap. Same
        # destructive/mutating label gate, route-change + host-scope check and
        # shared max_clicks budget as the nav-chrome pass above (so the two
        # passes together never exceed the per-page cap).
        routes |= self._collect_generic_routes(
            domain, self.max_clicks - len(labels))
        if routes:
            dbg_ok('clickable routes discovered', cat='scan', count=len(routes))
        return routes

    @staticmethod
    def _blob_is_mutating(blob) -> bool:
        """The exact state-changing label test _interact applies: True when the
        control's text/aria/title/class/icon blob contains any MUTATING verb
        (MUTATING ⊇ DESTRUCTIVE). Shared so the generic-container pass and
        _interact screen candidates through one gate, never a weaker copy."""
        return any(m in blob for m in MUTATING)

    # Generic JS-navigation containers: list rows, cards and tiles that route
    # via an onClick handler on a non-semantic element (<div class="card">,
    # <li>, <tr>, [role="row"]) with NO <a href>, so neither _collect_links nor
    # the nav-chrome pass above ever reaches the detail pages behind them.
    _GENERIC_CLICK_SELECTOR = (
        '[role="row"], [data-testid], li, tr, .card, .list-item, '
        '.item, .result, .row')

    # JS: the outermost pointer-cursor containers in the main content area that
    # are visible, not inside a form, not themselves a link/field/aria control,
    # and not nested inside another pointer container. Requiring
    # getComputedStyle(el).cursor === 'pointer' keeps inert layout (plain <li>,
    # Bootstrap .row grids) out — only elements the app styled as clickable.
    # Returns live elements (Selenium wraps them as WebElements) so the normal
    # visibility and label checks still apply in Python.
    _GENERIC_CANDIDATE_JS = r"""
        var sel = arguments[0], limit = arguments[1];
        var main = document.querySelector(
            'main, [role="main"], #app, #root, #main, .content, .main-content')
            || document.body;
        var out = [], nodes = main.querySelectorAll(sel);
        for (var i = 0; i < nodes.length && out.length < limit; i++) {
            var el = nodes[i];
            if (el.matches('a[href], button, input, select, textarea,' +
                    ' [role="button"], [role="link"], [role="tab"],' +
                    ' [role="menuitem"]')) continue;
            var r = el.getBoundingClientRect();
            if (r.width === 0 || r.height === 0) continue;
            var cs = getComputedStyle(el);
            if (cs.cursor !== 'pointer') continue;
            if (cs.visibility === 'hidden' || cs.display === 'none') continue;
            if (el.closest('form')) continue;
            // Has a real link inside — the link crawl already reaches it.
            if (el.querySelector('a[href]')) continue;
            // Keep only the outermost pointer container (skip nested dupes).
            var p = el.parentElement, nested = false;
            while (p && p !== main) {
                if (p.matches(sel) &&
                        getComputedStyle(p).cursor === 'pointer') {
                    nested = true; break;
                }
                p = p.parentElement;
            }
            if (nested) continue;
            out.push(el);
        }
        return out;
    """

    def _collect_generic_routes(self, domain, budget) -> set:
        """Click generic JS-nav containers and record only clicks that change
        the URL to an in-scope route. Conservative by construction: candidates
        must be styled clickable (cursor:pointer), outside any form, not a
        link/submit control, and pass the SAME MUTATING label gate _interact
        uses (icon-aware blob, reused via _blob_is_mutating) — anything
        delete/remove/save/edit/… is skipped. After a navigating click it
        returns to the list with driver.back() so it can keep probing other
        rows and never strands the caller on a detail page. Dedup by label+slot;
        every click counts against the shared max_clicks budget."""
        routes: set = set()
        if budget <= 0 or not self.running:
            return routes
        seen = set()
        while budget > 0 and self.running:
            try:
                cands = self.driver.execute_script(
                    self._GENERIC_CANDIDATE_JS, self._GENERIC_CLICK_SELECTOR, 60)
            except Exception:
                dbg_warn('generic-route candidate query failed; ending pass', cat='scan')
                break
            if not cands:
                break
            target, target_sig = None, None
            for idx, el in enumerate(cands):
                try:
                    # Reuse the existing visibility/enabled checks.
                    if not (el.is_displayed() and el.is_enabled()):
                        continue
                    txt = (el.text or '').strip().split('\n')[0]
                    # Icon-aware label blob, built exactly as _interact does, so
                    # an icon-only destructive control (trash glyph, no text) is
                    # caught too.
                    blob = ' '.join(filter(None, [
                        txt.lower(),
                        (el.get_attribute('aria-label') or '').lower(),
                        (el.get_attribute('title') or '').lower(),
                        (el.get_attribute('class') or '').lower()]))
                    try:
                        for ic in el.find_elements(
                                By.CSS_SELECTOR, 'i, svg, use, [class*="icon"]'):
                            blob += ' ' + ' '.join(filter(None, [
                                (ic.get_attribute('class') or '').lower(),
                                (ic.get_attribute('href') or '').lower(),
                                (ic.get_attribute('xlink:href') or '').lower()]))
                    except Exception:
                        pass
                    # SAME gate as the click paths — never click a mutating one.
                    if not self.unsafe and self._blob_is_mutating(blob):
                        continue
                    sig = (txt or el.get_attribute('data-testid') or '', idx)
                    if sig in seen:
                        continue
                    target, target_sig = el, sig
                    break
                except Exception:
                    continue
            if target is None:
                break
            seen.add(target_sig)
            try:
                before = self.driver.current_url
                self.driver.execute_script('arguments[0].click();', target)
                budget -= 1
                self._wait_ready(max_wait=4)
                after = self.driver.current_url
                if after != before:
                    if _host_only(urlparse(after).netloc) == _host_only(domain):
                        routes.add(after)
                        self._log(f'  clicked row -> {after[:55]}')
                    # Return to the list page: keep probing other rows and never
                    # leave the browser on a detail / off-host page (an opened
                    # modal that didn't change the URL needs no back()).
                    try:
                        self.driver.back()
                        self._wait_ready(max_wait=4)
                    except Exception:
                        break
            except Exception:
                continue
        if routes:
            dbg_ok('generic routes discovered', cat='scan', count=len(routes))
        return routes

    # Non-destructive interactive controls a real user would click to exercise
    # the page (and make it fire its read-style API calls, revealing params like
    # orderBy / page / search filters).
    _INTERACT_SELECTORS = (
        'button', '[role="button"]', '[role="tab"]', '.el-tabs__item',
        '.nav-tabs a', 'th[role="columnheader"]', 'thead th', '.sortable',
        '.el-table__header-wrapper th', '.caret-wrapper', '.sort-caret',
        '.pagination li', '.el-pagination button', '.el-pager li',
    )
    # UNSAFE (proxy on) extra controls — every button/submit/checkbox/radio a
    # user would press, with no destructive-label filtering (links are followed
    # by the normal crawl, so they aren't re-clicked here).
    _UNSAFE_SELECTORS = (
        'button', 'input[type="submit"]', 'input[type="button"]',
        'input[type="checkbox"]', 'input[type="radio"]', '[role="button"]',
        'summary', '[onclick]',
    )
    # Inputs to fill with a probe value: only search-like fields (avoids
    # submitting create/edit forms).
    _SEARCH_HINTS = ('search', 'query', 'keyword', 'filter', 'find', 'q',
                     'busca', 'buscar', 'recherche', 'suche', '搜索', '查询')
    # Labels/classes that mark a button as a search/filter trigger (so a
    # button-driven search fires even when Enter doesn't). Non-destructive only.
    _SEARCH_BTN_HINTS = ('search', 'filter', 'query', 'find', 'go',
                         'busca', 'buscar', 'filtrar', 'recherche', 'suchen',
                         '搜索', '查询', '筛选', '検索')
    _SEARCH_PROBE = 'recon'

    def _click_search_trigger(self, input_el) -> bool:
        """Click a search/filter/query button near `input_el` (same form or
        toolbar/header container) so button-driven searches fire and their
        request — and POST body — is captured. Hint-gated and skips anything
        that looks state-changing (MUTATING), so nothing destructive is clicked."""
        try:
            scope = input_el.find_element(
                By.XPATH,
                './ancestor::form[1] | ./ancestor::*[contains(@class,"search") '
                'or contains(@class,"filter") or contains(@class,"toolbar") '
                'or contains(@class,"header") or contains(@class,"operation")][1]')
        except Exception:
            scope = None
        try:
            btns = (scope or self.driver).find_elements(
                By.CSS_SELECTOR,
                'button, [role="button"], .el-button, input[type="submit"], '
                '[class*="search"], [class*="filter"]')
        except Exception:
            btns = []
        for b in btns:
            try:
                if not b.is_displayed():
                    continue
                blob = ' '.join(filter(None, [
                    (b.text or '').strip().lower(),
                    (b.get_attribute('aria-label') or '').lower(),
                    (b.get_attribute('title') or '').lower(),
                    (b.get_attribute('class') or '').lower()]))
                if not self.unsafe and any(m in blob for m in MUTATING):
                    continue
                if any(h in blob for h in self._SEARCH_BTN_HINTS):
                    self.driver.execute_script('arguments[0].click();', b)
                    return True
            except Exception:
                continue
        return False

    # Benign throwaway values submitted into auth forms purely to make the page
    # fire its real login request, so the endpoint (URL + method + body) can be
    # captured. They are expected to FAIL auth — never real credentials.
    _PROBE_EMAIL = 'recon@example.com'
    _PROBE_USER  = 'recon'
    _PROBE_PASS  = 'ReconProbe!123'
    # Markers that say a password-bearing form is a registration, not a login —
    # skip those so the probe never creates an account / mutates server state.
    _SIGNUP_MARKERS = ('register', 'registration', 'signup', 'sign-up', 'sign up',
                       'create account', 'create-account', 'join', 'cadastr')

    def _probe_login_forms(self, domain) -> set:
        """Fill auth/login forms with throwaway values and submit them so the
        page fires its real authentication request (commonly a JS fetch/XHR with
        a JSON or form body). That request is captured by the fetch/XHR
        instrumentation and becomes a fuzzable endpoint — the only way to surface
        a login POST whose URL, method and body live entirely in page JavaScript.

        Scoped to genuine login gates — exactly one visible password field and no
        sign-up markers — so it doesn't create server state. One submit per
        distinct form per scan; benign values mean it is just a failed login.
        Skipped in Stealth mode (active, makes a request)."""
        routes: set = set()
        if self.mode == 'Stealth' or not self.running:
            return routes
        try:
            forms = self.driver.find_elements(By.TAG_NAME, 'form')
        except Exception:
            dbg_warn('enumerating login forms failed', cat='scan')
            forms = []
        for form in forms:
            if not self.running:
                break
            try:
                pwds = [e for e in form.find_elements(
                    By.CSS_SELECTOR, 'input[type="password"]') if e.is_displayed()]
                if len(pwds) != 1:      # 0 → not auth; 2+ → registration / change-pw
                    continue
                blob = ' '.join(filter(None, [
                    form.get_attribute('id'), form.get_attribute('class'),
                    form.get_attribute('action'), form.get_attribute('name'),
                    form.text])).lower()
                if any(w in blob for w in self._SIGNUP_MARKERS):
                    continue
                sig = (form.get_attribute('action') or '') + '|' + \
                    urlparse(self.driver.current_url).path
                if sig in self._probed_forms:
                    continue
                self._probed_forms.add(sig)
                before = self.driver.current_url
                # Auth Scan: this is a genuine login gate, so prompt for the
                # host's credentials BEFORE submitting — otherwise the throwaway
                # probe fires first (the login form is often on a 200 landing
                # page, not behind an auth wall) and the real creds never reach
                # this form. A 'form' credential triggers the real browser login
                # in _maybe_prompt_auth; _fill_and_submit then uses self.username/
                # self.password instead of the probe values.
                if self.auth_scan:
                    login_node = SiteNode(url=before)
                    login_node.status_code = 200
                    try:
                        self._maybe_prompt_auth(login_node, before, force=True)
                    except Exception:
                        dbg_exc('auth prompt for login form failed', cat='scan')
                    if self.logged_in:
                        # The real login already fired (and was captured); the
                        # form is gone, so don't submit anything over it.
                        continue
                    if not (self.username or self.password):
                        # User decision: with Auth Scan ON, NEVER submit the
                        # throwaway probe values into a real login form. No
                        # usable form credential (prompt cancelled / non-form
                        # type / left blank) → skip this login form entirely;
                        # it just won't be auto-discovered via submit.
                        self._log('  login form: Auth Scan on but no credentials '
                                  'supplied — not submitting (probe values withheld)')
                        continue
                if not self._fill_and_submit(form, pwds[0]):
                    continue
                self._log('  login form: submitted probe credentials to capture '
                          'the auth request')
                self._wait_ready(max_wait=6)
                after = self.driver.current_url
                if after != before and \
                        _host_only(urlparse(after).netloc) == _host_only(domain):
                    routes.add(after)
            except Exception:
                continue
        if routes or self._probed_forms:
            dbg_ok('login forms probed', cat='scan', new_routes=len(routes),
                   forms_probed=len(self._probed_forms))
        return routes

    def _fill_and_submit(self, form, pwd_el) -> bool:
        """Fill a form's visible text-like inputs with benign probe values and
        submit it. Returns True if a submit was actually triggered."""
        try:
            fields = form.find_elements(By.CSS_SELECTOR, 'input, textarea')
        except Exception:
            dbg_warn('enumerating form fields failed', cat='scan')
            fields = []
        filled = False
        for el in fields:
            try:
                if not (el.is_displayed() and el.is_enabled()):
                    continue
                t = (el.get_attribute('type') or 'text').lower()
                if t in ('hidden', 'submit', 'button', 'reset', 'file', 'image',
                         'checkbox', 'radio', 'range', 'color'):
                    continue
                # When the user has supplied real login credentials for this host
                # (a 'form' auth-scan cred → self.username/self.password), submit
                # THOSE so the login actually succeeds, the endpoint is still
                # discovered, and the session ends up authenticated — never leak
                # the throwaway discovery values. Fall back to the benign probe
                # values only when no credentials were supplied.
                if t == 'password':
                    val = self.password or self._PROBE_PASS
                elif t == 'email':
                    val = (self.username if (self.username and '@' in self.username)
                           else self._PROBE_EMAIL)
                else:
                    attrs = ' '.join(filter(None, [
                        el.get_attribute('name'), el.get_attribute('id'),
                        el.get_attribute('autocomplete'),
                        el.get_attribute('placeholder')])).lower()
                    if 'email' in attrs:
                        val = (self.username if (self.username and '@' in self.username)
                               else self._PROBE_EMAIL)
                    else:
                        val = self.username or self._PROBE_USER
                el.clear()
                el.send_keys(val)
                filled = True
            except Exception:
                continue
        if not filled:
            return False
        # Trigger submission so JS submit handlers (fetch-based logins) fire:
        # click the submit control, else requestSubmit()/submit(), else Enter.
        try:
            btns = form.find_elements(
                By.CSS_SELECTOR,
                'button[type="submit"], input[type="submit"], button')
            btn = next((b for b in btns
                        if b.is_displayed() and b.is_enabled()), None)
            if btn is not None:
                self.driver.execute_script('arguments[0].click();', btn)
                return True
        except Exception:
            pass
        try:
            self.driver.execute_script(
                'if(arguments[0].requestSubmit){arguments[0].requestSubmit();}'
                'else{arguments[0].submit();}', form)
            return True
        except Exception:
            pass
        try:
            pwd_el.send_keys(Keys.RETURN)
            return True
        except Exception:
            dbg_warn('form submit triggered no handler (click/submit/Enter all failed)',
                     cat='scan')
            return False

    # How many times to scroll toward the bottom to trigger scroll-loaded lazy
    # content (IntersectionObserver feeds, "load more on scroll", virtualized
    # lists). Kept deliberately small — each pass costs a readiness wait of
    # wall-clock — and scaled with the mode like max_clicks, but far more
    # conservatively. The height-didn't-grow early-break (see below) means an
    # ordinary static page costs a single pass whatever this cap is.
    _SCROLL_PASSES = {'Stealth': 2, 'Normal': 3, 'Aggressive': 5}

    def _scroll_lazy_content(self):
        """Side-effect-free scroll pass: scroll toward the bottom a few times so
        scroll-triggered lazy content (infinite-scroll feeds, load-more-on-
        scroll, IntersectionObserver-driven virtualized lists) loads and its
        rows/links become visible to the later interaction and link-collection
        passes. Clicks nothing — scrolling only. Stops as soon as the page
        height stops growing, so a non-infinite page costs ~1 scroll + 1 short
        readiness wait. Fully guarded so a JS error can never abort _interact."""
        try:
            passes = self._SCROLL_PASSES.get(self.mode, 3)
            for _ in range(passes):
                if not self.running:
                    break
                try:
                    before_h = self.driver.execute_script(
                        'return document.body.scrollHeight')
                except Exception:
                    break
                try:
                    self.driver.execute_script(
                        'window.scrollTo(0, document.body.scrollHeight)')
                except Exception:
                    break
                # Let scroll-triggered lazy content load before measuring again.
                self._wait_ready(max_wait=4)
                try:
                    after_h = self.driver.execute_script(
                        'return document.body.scrollHeight')
                except Exception:
                    break
                # Height didn't grow → nothing more lazy-loaded; stop. This
                # bounds a static/finite page to one cheap pass.
                if not after_h or after_h <= before_h:
                    break
        except Exception:
            dbg_warn('lazy-content scroll pass failed', cat='scan')

    def _interact(self, domain) -> set:
        """Drive the page like a user — type a probe into search boxes and click
        non-destructive controls (buttons, tabs, sortable headers, pagination) —
        so the app fires the XHR/fetch calls (and reveals the params) it only
        issues on interaction. Route changes are returned as new pages; the
        triggered requests are captured by the network instrumentation. Bounded
        by max_clicks; skips anything whose label looks state-changing."""
        routes = set()
        budget = self.max_clicks
        if budget <= 0:
            return routes

        # Scroll-trigger lazy content FIRST, before any pass below can navigate
        # and return early (step 2 returns on the first navigating click). A
        # bounded, side-effect-free scroll fires IntersectionObserver feeds /
        # "load more on scroll" / virtualized lists so their rows and links are
        # present for the interaction passes here and the later link re-collect.
        self._scroll_lazy_content()

        # 0) Submit auth/login forms with throwaway values so the page fires its
        #    real login request — often a JS fetch/XHR whose URL, method and body
        #    exist only in the page's JavaScript and are invisible until submit.
        #    That request is captured by the instrumentation and becomes a
        #    fuzzable endpoint (e.g. POST /login {email,password}).
        try:
            routes |= self._probe_login_forms(domain)
        except Exception:
            dbg_exc('login-form probing pass failed', cat='scan')

        # 1) Fill visible text inputs. SAFE mode: only search-like fields (avoids
        #    submitting create/edit forms). UNSAFE (proxy on): EVERY text field,
        #    like a user typing into the whole page.
        sel_inputs = (
            'input[type="search"], input[type="text"], input[type="email"], '
            'input[type="tel"], input[type="url"], input[type="number"], '
            'input[type="password"], input:not([type]), textarea'
            if self.unsafe else
            'input[type="search"], input[type="text"], input:not([type])')
        try:
            inputs = self.driver.find_elements(By.CSS_SELECTOR, sel_inputs)
        except Exception:
            dbg_warn('enumerating interactable inputs failed', cat='scan')
            inputs = []
        for el in inputs:
            if budget <= 0 or not self.running:
                break
            try:
                if not (el.is_displayed() and el.is_enabled()):
                    continue
                attrs = ' '.join(filter(None, [
                    el.get_attribute('name'), el.get_attribute('id'),
                    el.get_attribute('placeholder'), el.get_attribute('type'),
                    el.get_attribute('aria-label')])).lower()
                if not self.unsafe:
                    is_search = (el.get_attribute('type') == 'search'
                                 or any(h in attrs for h in self._SEARCH_HINTS))
                    if not is_search or 'password' in attrs:
                        continue
                before = self.driver.current_url
                el.clear()
                el.send_keys(self._SEARCH_PROBE)
                el.send_keys(Keys.RETURN)
                # Enter alone often doesn't fire Element-Plus / button-driven
                # searches — also click a nearby search/filter button so the
                # query request goes out and its POST body is captured.
                self._click_search_trigger(el)
                budget -= 1
                self._wait_ready(max_wait=5)
                after = self.driver.current_url
                if after != before and \
                        _host_only(urlparse(after).netloc) == _host_only(domain):
                    routes.add(after)
            except Exception:
                continue

        # 2) Click controls (re-querying each time, since clicks mutate the DOM).
        #    SAFE mode skips state-changing labels; UNSAFE adds every button/
        #    submit/checkbox and clicks them all (no destructive filtering).
        click_selectors = (self._INTERACT_SELECTORS + self._UNSAFE_SELECTORS
                           if self.unsafe else self._INTERACT_SELECTORS)
        seen = set()
        for sel in click_selectors:
            if budget <= 0 or not self.running:
                break
            try:
                count = len(self.driver.find_elements(By.CSS_SELECTOR, sel))
            except Exception:
                count = 0
            for i in range(count):
                if budget <= 0 or not self.running:
                    break
                try:
                    els = self.driver.find_elements(By.CSS_SELECTOR, sel)
                    if i >= len(els):
                        break
                    el = els[i]
                    if not el.is_displayed():
                        continue
                    txt = (el.text or el.get_attribute('aria-label') or '').strip().lower()
                    # Match MUTATING against text AND title/class/descendant-icon
                    # class, so an icon-only control (e.g. a trash-icon delete
                    # button with no text or aria-label) is still filtered out —
                    # text alone misses it and would let it be clicked.
                    blob = ' '.join(filter(None, [
                        txt,
                        (el.get_attribute('title') or '').lower(),
                        (el.get_attribute('class') or '').lower()]))
                    try:
                        for ic in el.find_elements(
                                By.CSS_SELECTOR, 'i, svg, use, [class*="icon"]'):
                            blob += ' ' + ' '.join(filter(None, [
                                (ic.get_attribute('class') or '').lower(),
                                (ic.get_attribute('href') or '').lower(),
                                (ic.get_attribute('xlink:href') or '').lower()]))
                    except Exception:
                        pass
                    key = (sel, txt, i)
                    if not self.unsafe and self._blob_is_mutating(blob):
                        continue
                    if key in seen:
                        continue
                    seen.add(key)
                    before = self.driver.current_url
                    self.driver.execute_script('arguments[0].click();', el)
                    budget -= 1
                    self._wait_ready(max_wait=4)
                    after = self.driver.current_url
                    if after != before and \
                        _host_only(urlparse(after).netloc) == _host_only(domain):
                        routes.add(after)
                        # Navigated away — stop clicking stale elements; the new
                        # page will be crawled (and interacted with) on its own.
                        return routes
                except Exception:
                    continue
        if routes:
            dbg_ok('interaction pass found routes', cat='scan', count=len(routes))
        return routes

    # ── API endpoint & JS bundle discovery ──────────────────
    def _collect_scripts(self, base_url, domain) -> set:
        """Same-domain scripts the page uses — static <script src> tags AND
        any scripts the browser loaded at runtime (lazy chunks, dynamic
        import(), injected analytics, …) read from the Performance API."""
        out = set()
        try:
            for s in self.driver.find_elements(By.TAG_NAME, 'script'):
                try:
                    src = s.get_attribute('src')
                except Exception:
                    continue
                if not src:
                    continue
                pu = urlparse(urljoin(base_url, src.strip()))
                if pu.scheme in ('http', 'https') and self._same_site(pu.netloc):
                    out.add(pu._replace(fragment='').geturl())
        except Exception as e:
            dbg_warn('static script scan failed', cat='scan', err=e)
            self._log(f'script scan error: {e}')
        # Dynamically-loaded scripts via Performance API. Include anything the
        # browser called a 'script', plus 'fetch'/XHR resources whose path ends
        # in .js/.mjs (ES-module dynamic / static imports register as 'fetch'
        # in many browser versions — e.g. shared "chunk-*.js" modules).
        try:
            items = self.driver.execute_script(
                "return (window.performance.getEntriesByType('resource')||[])"
                ".map(function(e){return [e.name, e.initiatorType];});")
        except Exception:
            dbg_warn('reading Performance resource entries (scripts) failed', cat='scan')
            items = []
        for item in items or []:
            try:
                name, itype = item[0], item[1]
            except Exception:
                continue
            pu = urlparse(name)
            if pu.scheme not in ('http', 'https') or not self._same_site(pu.netloc):
                continue
            path_low = (pu.path or '').lower()
            is_js_url = path_low.endswith(('.js', '.mjs'))
            if itype == 'script' or (itype in ('fetch', 'xmlhttprequest') and is_js_url):
                out.add(pu._replace(fragment='').geturl())
        if out:
            dbg_ok('same-site scripts collected', cat='scan', count=len(out))
        return out

    def _collect_api_perf(self, domain) -> set:
        """XHR/fetch calls the page already made, read from the Performance API."""
        out = set()
        try:
            entries = self.driver.execute_script(
                "return (window.performance.getEntriesByType('resource')||[])"
                ".map(function(e){return [e.name, e.initiatorType];});")
        except Exception:
            dbg_warn('reading Performance resource entries (api) failed', cat='scan')
            entries = []
        for item in entries or []:
            try:
                name, itype = item[0], item[1]
            except Exception:
                continue
            if itype in ('xmlhttprequest', 'fetch', 'beacon'):
                pu = urlparse(name)
                if pu.scheme not in ('http', 'https') or not self._same_site(pu.netloc):
                    continue
                # JS module imports register as 'fetch'/xhr but are scripts, not
                # APIs — let _collect_scripts pick them up instead.
                if (pu.path or '').lower().endswith(('.js', '.mjs')):
                    continue
                out.add(pu._replace(fragment='').geturl())
        if out:
            dbg_ok('XHR/fetch endpoints from Performance API', cat='scan', count=len(out))
        return out

    # A path segment that looks dynamic — a numeric id or a UUID — which marks a
    # REST-style resource endpoint (/users/123, /orders/<uuid>) even when the
    # path carries none of the API_HINTS keywords.
    _DYN_SEG_RE = re.compile(
        r'/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'
        r'(?:[/?]|$)', re.I)
    # Static-asset extensions that are never API endpoints (kept out even when a
    # path happens to contain a hint substring).
    _ASSET_EXT = ('.js', '.mjs', '.css', '.map', '.png', '.jpg', '.jpeg', '.gif',
                  '.svg', '.webp', '.ico', '.woff', '.woff2', '.ttf', '.eot',
                  '.mp4', '.webm', '.mp3', '.pdf', '.zip', '.wasm')
    # Query-string keys that, when they're the ONLY params, mark a URL as media
    # resizing or tracking rather than a real API (image optimizers, UTM tags).
    _NOISE_QS_KEYS = {'w', 'h', 'q', 'url', 'dpr', 'fit', 'auto', 'fm', 'blur',
                      'quality', 'width', 'height', 'format', 'v', 'ver',
                      'utm_source', 'utm_medium', 'utm_campaign', 'utm_term',
                      'utm_content', 'fbclid', 'gclid', 'ref', 'rel'}

    def _looks_like_endpoint(self, path: str, raw: str) -> bool:
        """Generic (non-product-specific) test for whether a URL/path is worth
        recording as an API/data endpoint. Framework/media/tracking plumbing
        (API_NOISE) is rejected up front so it never pollutes the graph."""
        rawlow = (raw or '').lower()
        if any(nz in rawlow for nz in API_NOISE):
            return False
        low = path.lower()
        if low.endswith(self._ASSET_EXT):
            return False
        if any(h in low for h in API_HINTS):
            return True
        # A query string with an actual parameter → a dynamic endpoint, but a bare
        # image-resize/tracking param set (?w=&q=, ?utm_*) is not an API.
        if '?' in raw and '=' in raw.split('?', 1)[1]:
            qs = raw.split('?', 1)[1].lower()
            keys = {kv.split('=', 1)[0] for kv in qs.split('&') if kv}
            if keys and keys <= self._NOISE_QS_KEYS:
                return False
            return True
        # A REST-style resource path with a numeric/UUID segment.
        if self._DYN_SEG_RE.search(low):
            return True
        return False

    # POST indicators near a mined URL: fetch/axios/jQuery .post, an explicit
    # method:"POST", or XHR .open("POST", …). Used to tag a JS-mined endpoint as
    # POST rather than assuming GET.
    _POST_HINT_RE = re.compile(
        r'\.post\s*\(|\$\.post|axios\.post|http\.post|'
        r'method\s*[:=]\s*["\']post["\']|type\s*[:=]\s*["\']post["\']|'
        r'\.open\s*\(\s*["\']post["\']', re.I)

    def _method_for(self, url, ctx) -> str:
        """Best-guess HTTP method for a mined endpoint: GraphQL is POST (C), and a
        POST call-site hint in the surrounding source marks it POST (B); otherwise
        GET. Never sends anything — this is a static read of the source."""
        low = url.lower()
        if ('/graphql' in low or '/graphiql' in low
                or low.rstrip('/').endswith('/gql')):
            return 'POST'
        if self._POST_HINT_RE.search(ctx or ''):
            return 'POST'
        return 'GET'

    # axios/fetch `baseURL: "/api/v1"` (and baseUrl / "base_url") written in app
    # source — the path the frontend prepends to every relative API call.
    # Case-insensitive so axios's canonical `baseURL` (and base_url/baseUrl) all
    # match — otherwise the whole base-relocation feature misses the common one.
    _BASEURL_RE = re.compile(
        r'base[_]?url["\']?\s*[:=]\s*["\'](/[^"\']{1,60})["\']', re.I)
    # The same baseURL literal, but written as a FULL cross-host URL:
    # `baseURL: 'https://api.example.com/v1'`. Host + optional path prefix; the
    # host may carry a port. Lets a bundle-only endpoint be relocated onto the
    # API host (scope-gated) rather than the page host it was declared on.
    _BASEURL_FULL_RE = re.compile(
        r'base[_]?url["\']?\s*[:=]\s*["\'](https?://[^"\']{1,160})["\']', re.I)
    # A versioned API root inside an observed URL path: '/api/v1/x' -> '/api/v1'.
    _VER_SEG_RE = re.compile(r'^(/.*?/v\d+)(?=/|$)', re.I)

    def _learn_api_base_literal(self, text):
        """Record any API base declared in app source (axios/fetch baseURL).
        A root-relative base ('/api/v1') goes into api_base_hints and relocates
        onto the page host as before. A full cross-host URL
        ('https://api.example.com/v1') is parsed to (scheme, host, prefix) and
        stashed in api_base_urls so the relocation pass can target that host —
        gated there by the crawl's scope check. Dynamic; nothing hardcoded."""
        text = text or ''
        for m in self._BASEURL_RE.finditer(text):
            base = '/' + m.group(1).strip('/')
            if len(base) > 1 and not base.startswith('//'):
                self.api_base_hints.add(base)
        for m in self._BASEURL_FULL_RE.finditer(text):
            pu = urlparse(m.group(1))
            if pu.scheme in ('http', 'https') and pu.netloc:
                prefix = '/' + (pu.path or '').strip('/')
                prefix = '' if prefix == '/' else prefix
                self.api_base_urls.add((pu.scheme, pu.netloc, prefix))

    def _learn_api_bases_from_observed(self, observed):
        """Infer the API base prefix from real same-host traffic: a versioned
        segment (/api/v1/…) in an observed request URL marks '/api/v1' as a base.
        Complements the source-declared baseURL so detection works even when the
        base isn't a literal in the bundle."""
        for o in observed or []:
            path = urlparse(o.get('url', '')).path or ''
            mm = self._VER_SEG_RE.match(path)
            if mm:
                self.api_base_hints.add(mm.group(1).lower())

    # ── Template-literal / bare-relative endpoint recovery ───────────────────
    # The main quote/backtick regex below requires the first char after the
    # opening delimiter to be 'h' (http) or '/', so two very common modern call
    # shapes mine ZERO endpoints: a template literal that opens with an
    # interpolation (`${API_BASE}/users/search`) and a bare-relative API string
    # ('api/v2/users'). The helpers here recover just the PATH from those; the
    # caller runs each through the SAME _looks_like_endpoint gate, _method_for
    # and _mined_rel stash the main pass uses — no parallel downstream.
    #
    # Interior `${…}` interpolations are rewritten to this placeholder segment
    # so a mined path stays a valid, fetchable URL (/api/users/${id} ->
    # /api/users/1). '1' — not a brace token like '{id}' — because mined paths
    # are actually requested and relocated downstream (_emit_spec_endpoint), and
    # '1' is a real segment that _DYN_SEG_RE already recognises as a dynamic REST
    # id; the only brace placeholder in the codebase ('{lc}') is a grouping *key*
    # for collapsing locale variants, never a URL that gets fetched.
    _DYN_PLACEHOLDER = '1'
    _INTERP_RE = re.compile(r'\$\{[^}]*\}')
    _TEMPLATE_LIT_RE = re.compile(r'`([^`]*)`')
    # A template-literal prefix (text before the first '/') that marks the string
    # as "interpolated base + path": only `${…}` interpolations and identifier/
    # concat chars, and it MUST contain at least one interpolation — otherwise
    # the leading text is a literal, not a base, and there's nothing to drop.
    # Rejects 'https:' (colon), sentences (spaces), etc.
    _TPL_PREFIX_RE = re.compile(r'(?:\$\{[^}]*\}|[\w$.])*')
    # Bare-relative quoted strings ('api/v2/users'): no leading '/', not a URL.
    _BARE_REL_RE = re.compile(
        r'''["'](?!/)(?![a-z]+:)([A-Za-z][\w./-]{0,255})["']''')
    # Only accept a bare-relative string when it opens with one of these API
    # tokens, so plumbing like 'application/json' or 'text/html' (which would
    # otherwise slip past _looks_like_endpoint via a '/json' substring) is never
    # mistaken for an endpoint. Conservative on purpose.
    _BARE_API_PREFIXES = (
        'api/', 'api-', 'apis/', 'rest/', 'restapi/', 'rpc/', 'jsonrpc/',
        'graphql', 'gql/', 'oauth', 'services/', 'service/', 'svc/',
        'internal/', 'private/', 'backend/', 'bff/', 'trpc/', 'wp-json/',
        'v1/', 'v2/', 'v3/', 'v4/', 'v5/', 'v6/', 'v7/', 'v8/', 'v9/')

    def _template_literal_path(self, inner: str):
        """Recover a root-relative PATH from the body of a template literal that
        opens with an interpolation, e.g. '${API_BASE}/users/search' ->
        '/users/search' and '${baseURL}/api/v1/orders?page=${p}' ->
        '/api/v1/orders'. Returns None when the string isn't an interpolated
        base + path (so literal text, and '/'-anchored strings the main pass
        already handles, are left alone)."""
        idx = inner.find('/')
        if idx <= 0:            # no path, or '/'-anchored (main pass handles it)
            return None
        prefix = inner[:idx]
        if '${' not in prefix or not self._TPL_PREFIX_RE.fullmatch(prefix):
            return None
        # Path only — drop a query/fragment (its '${p}' bits carry no path).
        path = re.split(r'[?#\s]', inner[idx:], 1)[0]
        path = self._INTERP_RE.sub(self._DYN_PLACEHOLDER, path)
        if '${' in path or not path.startswith('/'):
            return None
        return path

    def _recover_template_paths(self, text):
        """Yield (path, start, end) for endpoint paths the main quote/backtick
        regex can't anchor on: template literals opening with an interpolation,
        and bare-relative API strings. Gating/stashing is the caller's job (the
        same _looks_like_endpoint / _mined_rel path the main pass uses)."""
        for m in self._TEMPLATE_LIT_RE.finditer(text):
            p = self._template_literal_path(m.group(1))
            if p:
                yield p, m.start(), m.end()
        for m in self._BARE_REL_RE.finditer(text):
            tok = m.group(1)
            if tok.lower().startswith(self._BARE_API_PREFIXES):
                yield '/' + tok, m.start(), m.end()

    def _endpoints_from_text(self, text, base_url, domain, from_source=False) -> dict:
        """Regex API-looking URLs/paths out of HTML or JS source and return
        {url: method}. Keeps the ones that look like endpoints (hint keyword,
        query params, or a REST-style id segment) and are in scope, inferring the
        method from the surrounding source (B: .post()/method:POST, C: GraphQL).
        Over-capture is safe; guessed GET endpoints that return the HTML shell are
        dropped downstream, and POST endpoints are never auto-sent.

        from_source=True (JS bundles / source maps) also stashes root-relative
        paths so they can be re-emitted under the detected API base after the
        crawl — the frontend writes them relative to axios's baseURL, so a bare
        '/hosts/command/search' is really '/api/v1/hosts/command/search'."""
        out: dict = {}
        if not text:
            return out
        if from_source:
            self._learn_api_base_literal(text)
            self._collect_request_models(text)
        for m in re.finditer(
                r"""["'`](https?://[^"'`\s]+|/[^"'`\s<>]{1,256})["'`]""", text):
            # Decode HTML entities (&amp; → &) so attribute-sourced URLs are
            # well-formed rather than carrying a literal &amp; in the query.
            raw = _html.unescape(m.group(1))
            # A '/'-anchored template literal reaches here with its interior
            # interpolations intact (`/api/users/${id}`); normalise each to a
            # numeric placeholder segment so the recorded path is a valid,
            # fetchable URL rather than carrying a literal '${id}'.
            if '${' in raw:
                raw = self._INTERP_RE.sub(self._DYN_PLACEHOLDER, raw)
            full = urljoin(base_url, raw)
            # Surface in-scope hosts embedded in a query param (image proxies,
            # redirectors) even when the wrapping URL itself isn't an endpoint.
            self._note_embedded_hosts(full)
            if not self._looks_like_endpoint(urlparse(raw).path or raw, raw):
                continue
            pu = urlparse(full)
            if pu.scheme in ('http', 'https') and self._host_in_scope(pu.netloc):
                self._note_subdomain(pu.netloc)
                url = pu._replace(fragment='').geturl()
                ctx = text[max(0, m.start() - 48): m.end() + 72]
                method = self._method_for(url, ctx)
                if out.get(url) != 'POST':
                    out[url] = method
                # Stash root-relative source paths for post-crawl base expansion
                # (POST wins over an assumed GET for the same path).
                if (from_source and raw.startswith('/')
                        and not raw.startswith('//') and pu.path):
                    rec = self._mined_rel.setdefault(
                        pu.path, {'method': method, 'params': {}})
                    if method == 'POST':
                        rec['method'] = 'POST'
        # ── Recover paths the leading-h/-slash anchor above cannot reach ──
        # Template literals opening with an interpolation and bare-relative API
        # strings (see the helpers above). Each recovered path runs through the
        # exact same gate, method inference and _mined_rel stash as the pass
        # above, so over-capture stays bounded by _looks_like_endpoint and base
        # relocation picks these up like any other source-mined path.
        for raw2, s2, e2 in self._recover_template_paths(text):
            full = urljoin(base_url, raw2)
            self._note_embedded_hosts(full)
            if not self._looks_like_endpoint(urlparse(raw2).path or raw2, raw2):
                continue
            pu = urlparse(full)
            if pu.scheme in ('http', 'https') and self._host_in_scope(pu.netloc):
                self._note_subdomain(pu.netloc)
                url = pu._replace(fragment='').geturl()
                ctx = text[max(0, s2 - 48): e2 + 72]
                method = self._method_for(url, ctx)
                if out.get(url) != 'POST':
                    out[url] = method
                if (from_source and raw2.startswith('/')
                        and not raw2.startswith('//') and pu.path):
                    rec = self._mined_rel.setdefault(
                        pu.path, {'method': method, 'params': {}})
                    if method == 'POST':
                        rec['method'] = 'POST'
        if out:
            dbg_ok('endpoints mined from text', cat='scan', count=len(out),
                   from_source=from_source)
        return out

    # ── OpenAPI / Swagger spec parsing (non-destructive body recovery) ─────
    # Placeholder by JSON-schema type, used to seed a request-body template the
    # user can edit/fuzz in the Repeater without anything being sent.
    _SCHEMA_PLACEHOLDER = {
        'string': '', 'integer': 0, 'number': 0, 'boolean': False,
        'array': [], 'object': {},
    }

    @staticmethod
    def _deref(spec: dict, node, seen=None):
        """Resolve a local JSON `$ref` ('#/components/schemas/Foo' or
        '#/definitions/Foo') against `spec`. Returns {} on external/cyclic/bad
        refs. Cycle-guarded so a self-referential schema can't loop forever."""
        seen = seen if seen is not None else set()
        hops = 0
        while isinstance(node, dict) and '$ref' in node and hops < 20:
            ref = node['$ref']
            if not isinstance(ref, str) or not ref.startswith('#/'):
                return {}
            if ref in seen:
                return {}
            seen.add(ref)
            cur = spec
            for part in ref[2:].split('/'):
                part = part.replace('~1', '/').replace('~0', '~')
                cur = cur.get(part) if isinstance(cur, dict) else None
                if cur is None:
                    return {}
            node = cur
            hops += 1
        return node if isinstance(node, dict) else {}

    @classmethod
    def _schema_template(cls, spec, schema, seen=None, depth=0):
        """Build a JSON-serialisable example object from a (possibly $ref'd)
        OpenAPI/Swagger schema: an object's properties become keys with
        type-appropriate placeholder values. Bounded depth; tolerant of partial
        schemas."""
        seen = seen if seen is not None else set()
        schema = cls._deref(spec, schema, set(seen))
        if not isinstance(schema, dict) or depth > 4:
            return ''
        # Merge allOf compositions (common for inherited request models).
        if isinstance(schema.get('allOf'), list):
            merged = {'type': 'object', 'properties': {}}
            for part in schema['allOf']:
                p = cls._deref(spec, part, set(seen))
                if isinstance(p.get('properties'), dict):
                    merged['properties'].update(p['properties'])
            if merged['properties']:
                schema = merged
        for alt in ('oneOf', 'anyOf'):
            if isinstance(schema.get(alt), list) and schema[alt]:
                schema = cls._deref(spec, schema[alt][0], set(seen))
        props = schema.get('properties')
        if isinstance(props, dict):
            out = {}
            for name, sub in props.items():
                out[name] = cls._schema_template(spec, sub, seen, depth + 1)
            return out
        t = schema.get('type')
        if t == 'array':
            item = cls._schema_template(spec, schema.get('items', {}),
                                        seen, depth + 1)
            return [item] if item not in ('', None, {}) else []
        if 'example' in schema:
            return schema['example']
        if isinstance(schema.get('enum'), list) and schema['enum']:
            return schema['enum'][0]
        return cls._SCHEMA_PLACEHOLDER.get(t, '')

    @staticmethod
    def _spec_base_url(spec: dict, spec_url: str) -> str:
        """Resolve the base URL endpoint paths are relative to: OpenAPI 3
        `servers[0].url`, or Swagger 2 `schemes`+`host`+`basePath`, falling back
        to the spec document's own origin."""
        pu = urlparse(spec_url)
        origin = f'{pu.scheme or "https"}://{pu.netloc}'
        servers = spec.get('servers')
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            u = (servers[0].get('url') or '').strip()
            if u.startswith(('http://', 'https://')):
                return u.rstrip('/')
            if u:
                return origin.rstrip('/') + '/' + u.strip('/')
        host = (spec.get('host') or '').strip()
        base = (spec.get('basePath') or '').strip()
        if host:
            scheme = (spec.get('schemes') or [pu.scheme or 'https'])[0]
            url = f'{scheme}://{host}'.rstrip('/')
            return url + ('/' + base.strip('/') if base else '')
        if base:
            return origin.rstrip('/') + '/' + base.strip('/')
        return origin

    def _parse_openapi_spec(self, spec_text, spec_url, domain) -> list:
        """Structurally parse an OpenAPI 3 / Swagger 2 document and return a list
        of endpoint records: {url, parent, method, params, body, ct}. For each
        operation it extracts the request-body schema (OpenAPI 3
        requestBody.content[json].schema, or Swagger 2 a `in:body` parameter)
        and turns it into a fuzzable param map + JSON template — recovering the
        POST body that URL-only mining misses, without sending anything."""
        try:
            spec = json.loads(spec_text)
        except Exception:
            dbg_warn('OpenAPI spec not valid JSON', cat='scan',
                     spec_len=len(spec_text or ''))
            return []
        if not isinstance(spec, dict):
            dbg_warn('OpenAPI spec not an object', cat='scan')
            return []
        paths = spec.get('paths')
        if not isinstance(paths, dict):
            dbg_warn('OpenAPI spec has no paths map', cat='scan')
            return []
        dbg_info('parsing OpenAPI/Swagger spec', cat='scan', path_count=len(paths))
        base = self._spec_base_url(spec, spec_url)
        out = []
        _METHODS = ('get', 'post', 'put', 'patch', 'delete')
        for path, ops in paths.items():
            if not isinstance(ops, dict):
                continue
            for method in _METHODS:
                op = ops.get(method)
                if not isinstance(op, dict):
                    continue
                template = ''
                # OpenAPI 3: requestBody.content['application/json'].schema
                rb = op.get('requestBody')
                if isinstance(rb, dict):
                    rb = self._deref(spec, rb)
                    content = rb.get('content') if isinstance(rb, dict) else None
                    if isinstance(content, dict):
                        mt = (content.get('application/json')
                              or next((v for k, v in content.items()
                                       if 'json' in k.lower()), None)
                              or next(iter(content.values()), None))
                        if isinstance(mt, dict) and mt.get('schema'):
                            template = self._schema_template(spec, mt['schema'])
                # Swagger 2: a parameter with in:body carries the schema.
                if template == '':
                    for p in (op.get('parameters') or []):
                        pd = self._deref(spec, p) if isinstance(p, dict) else {}
                        if pd.get('in') == 'body' and pd.get('schema'):
                            template = self._schema_template(spec, pd['schema'])
                            break
                params = (template if isinstance(template, dict) else {})
                body = json.dumps(template, ensure_ascii=False) if params else ''
                full = urljoin(base.rstrip('/') + '/', path.lstrip('/'))
                pu = urlparse(full)
                if pu.scheme not in ('http', 'https'):
                    continue
                if not self._host_in_scope(pu.netloc):
                    continue
                out.append({
                    'url': pu._replace(fragment='').geturl(),
                    'parent': spec_url, 'method': method.upper(),
                    'params': params, 'body': body,
                    'ct': 'application/json' if params else '',
                })
        dbg_ok('OpenAPI spec parsed', cat='scan', endpoints=len(out))
        return out

    # ── Source-map mining (non-destructive body/endpoint recovery) ────────
    # Per-scan cap on .map fetches and the bytes mined from each.
    _MAX_SOURCEMAPS = 40
    _MAP_BODY_CAP = 4_000_000
    _SOURCEMAP_RE = re.compile(r"""[#@]\s*sourceMappingURL=([^\s'"]+)""")
    # `.post('/url', …)` — the body arg may be an inline object OR a variable
    # (resolved by tracing its definition). Matches up to the start of the 2nd arg.
    _POST_CALL_RE = re.compile(
        r"""\.post\s*\(\s*[`'"]([^`'"]+)[`'"]\s*,\s*""", re.I)
    _OBJ_KEY_RE = re.compile(r"""[{,]\s*[`'"]?([A-Za-z_$][\w$]*)[`'"]?\s*:""")
    # Wrapper calls/identifiers around a body arg that aren't the model variable
    # (e.g. toRaw(form) / unref(x) / JSON.parse(...)) — skipped when picking the
    # identifier to trace.
    _ARG_SKIP = frozenset((
        'toRaw', 'unref', 'ref', 'reactive', 'shallowRef', 'shallowReactive',
        'toRefs', 'cloneDeep', 'clone', 'JSON', 'parse', 'stringify', 'Object',
        'assign', 'structuredClone', 'this', 'self', 'window', 'data',
        'undefined', 'null', 'true', 'false',
    ))

    @classmethod
    def _flat_keys(cls, obj: str) -> set:
        """Top-level keys of a `{…}` object-literal string, ignoring keys nested
        inside child objects/arrays (so `{page,filter:{a,b}}` → {page, filter},
        not {page, filter, a, b})."""
        inner = obj.strip()
        if inner.startswith('{'):
            inner = inner[1:]
        if inner.endswith('}'):
            inner = inner[:-1]
        prev = None
        while prev != inner:              # collapse nested {…}/[…] to a scalar
            prev = inner
            inner = re.sub(r'\{[^{}]*\}', '0', inner)
            inner = re.sub(r'\[[^\[\]]*\]', '0', inner)
        return set(cls._OBJ_KEY_RE.findall('{' + inner))

    @staticmethod
    def _balanced_braces(text, open_idx, cap=4000):
        """Return the {…}-balanced substring starting at `open_idx` (a '{'),
        ignoring braces inside strings. Bounded by `cap` chars."""
        depth, instr, esc = 0, '', False
        end = min(len(text), open_idx + cap)
        for i in range(open_idx, end):
            c = text[i]
            if instr:
                if esc:
                    esc = False
                elif c == '\\':
                    esc = True
                elif c == instr:
                    instr = ''
                continue
            if c in '"\'`':
                instr = c
            elif c == '{':
                depth += 1
            elif c == '}':
                depth -= 1
                if depth == 0:
                    return text[open_idx:i + 1]
        return ''

    def _resolve_var_keys(self, text, ident, near=0, _depth=0) -> set:
        """Trace a body-variable to its object definition and return its field
        names. Resolves `IDENT = {…}` / `const|let|var IDENT = reactive({…})` /
        `IDENT.value = {…}` (and one level of `...spread` composition), picking the
        definition nearest the call site. A short (1–2 char) name is traced only
        when it has a single, unambiguous definition — so a reused minified var
        (e.g. `s`) can't union unrelated objects. Static read — nothing is sent."""
        if _depth > 2 or not ident or ident in self._ARG_SKIP or ident[0].isdigit():
            return set()
        pat = re.compile(
            r'\b' + re.escape(ident) + r'(?:\.value)?\s*=\s*'
            r'(?:reactive|shallowReactive|ref|shallowRef|toRefs|observable|'
            r'computed)?\s*\(?\s*\{')
        matches = list(pat.finditer(text))
        if not matches:
            return set()
        # Ambiguous short name with more than one definition → unsafe to trace.
        if len(ident) < 3 and len(matches) != 1:
            return set()
        best = min(matches, key=lambda m: abs(m.start() - near))
        obj = self._balanced_braces(text, best.end() - 1)
        if not obj:
            return set()
        keys = self._flat_keys(obj)
        for sp in re.findall(r'\.\.\.([A-Za-z_$][\w$]*)', obj):
            if sp != ident:
                keys |= self._resolve_var_keys(text, sp, best.start(), _depth + 1)
        return keys

    def _authed_get_text(self, url) -> str:
        """Plain authenticated GET returning the response text (bounded), reusing
        the browser cookies + the host's stored credential. Used to fetch source
        maps; returns '' on any non-200 / error."""
        if not REQUESTS_AVAILABLE:
            return ''
        target = urlparse(url)._replace(fragment='').geturl()
        sess = requests.Session()
        try:
            for c in self.driver.get_cookies():
                sess.cookies.set(c.get('name'), c.get('value'),
                                 domain=c.get('domain'), path=c.get('path', '/'))
        except Exception:
            dbg_warn('copying cookies for authed GET failed', cat='scan')
        headers = {'User-Agent': self._browser_ua(), 'Accept': '*/*'}
        ah, acookie = self._auth_mutations(self._auth_for(url))
        headers.update(ah)
        if acookie:
            headers['Cookie'] = acookie
        try:
            r = sess.get(target, headers=headers, timeout=15, verify=False,
                         allow_redirects=True)
            if r.status_code != 200:
                dbg('authed GET non-200', cat='scan', status=r.status_code)
                return ''
            return r.text[:self._MAP_BODY_CAP]
        except Exception:
            dbg_warn('authed GET failed', cat='scan')
            return ''

    def _fetch_source_map(self, js_url, js_body) -> str:
        """Recover a JS bundle's original source via its source map and return the
        concatenated `sourcesContent`. Looks for a `sourceMappingURL` comment
        (inline data: URI or relative path), falling back to `<bundle>.map`.
        Non-destructive (a GET); skipped in Stealth and bounded by
        _MAX_SOURCEMAPS per scan. Returns '' when there's no usable map."""
        if not REQUESTS_AVAILABLE or self.mode == 'Stealth' or not self.running:
            return ''
        if getattr(self, '_maps_left', None) is None:
            self._maps_left = self._MAX_SOURCEMAPS
        if self._maps_left <= 0:
            return ''
        ref = ''
        for m in self._SOURCEMAP_RE.finditer(js_body or ''):
            ref = m.group(1)               # keep the last occurrence
        ref = _html.unescape(ref).strip()
        self._maps_left -= 1
        raw = ''
        try:
            if ref.startswith('data:'):
                import base64
                b64 = ref.split(',', 1)[1] if ',' in ref else ''
                raw = base64.b64decode(b64).decode('utf-8', 'ignore')
            else:
                map_url = (urljoin(js_url, ref) if ref
                           else js_url.split('?', 1)[0] + '.map')
                raw = self._authed_get_text(map_url)
        except Exception:
            dbg_warn('fetching source map failed', cat='scan')
            return ''
        try:
            data = json.loads(raw)
        except Exception:
            dbg_warn('source map not valid JSON', cat='scan', raw_len=len(raw or ''))
            return ''
        srcs = data.get('sourcesContent') if isinstance(data, dict) else None
        if not isinstance(srcs, list):
            return ''
        out, total = [], 0
        for s in srcs:
            if not isinstance(s, str):
                continue
            out.append(s)
            total += len(s)
            if total >= self._MAP_BODY_CAP:
                break
        return '\n'.join(out)

    def _post_bodies_from_source(self, text, base_url, domain) -> dict:
        """Recover POST request-body field names from readable source. Handles both
        an inline object — `.post('/url', { a, b })` — and a variable —
        `.post('/url', searchInfo)` — by tracing the variable to its object
        definition (incl. `...spread` composition). Returns {url: {field names}}
        for in-scope URLs. Static read only — nothing is sent."""
        out: dict = {}
        if not text:
            return out
        for m in self._POST_CALL_RE.finditer(text):
            raw_url = m.group(1)
            if not (raw_url.startswith('/') or raw_url.startswith('http')):
                continue
            full = urljoin(base_url, raw_url)
            pu = urlparse(full)
            if pu.scheme not in ('http', 'https') or not self._host_in_scope(pu.netloc):
                continue
            i = m.end()
            while i < len(text) and text[i] in ' \t\r\n':
                i += 1
            keys = set()
            if i < len(text) and text[i] == '{':
                # Inline object literal — its keys, plus any spread-in variables.
                obj = self._balanced_braces(text, i)
                keys |= self._flat_keys(obj)
                for sp in re.findall(r'\.\.\.([A-Za-z_$][\w$]*)', obj):
                    keys |= self._resolve_var_keys(text, sp, i)
            else:
                # Variable / expression arg — trace each identifier to its object.
                arg = text[i:i + 160].split(')')[0].split(',')[0]
                for ident in re.findall(r'[A-Za-z_$][\w$]*', arg):
                    keys |= self._resolve_var_keys(text, ident, m.start())
            if keys:
                out.setdefault(pu._replace(fragment='').geturl(),
                               set()).update(keys)
        if out:
            dbg_ok('POST bodies recovered from source', cat='scan', count=len(out))
        return out

    # Pagination key vocabularies used to recognise a "search/list request model"
    # object literal in source: a literal carrying one of each is almost certainly
    # a paginated request body, and its *other* keys are the endpoint's optional
    # fields (search term, orderBy/order, filters) that a validation error — which
    # only names *required* fields — never reveals.
    _PAGE_KEYS = frozenset(('page', 'pagenum', 'pageno', 'pageindex',
                            'pagenumber', 'current', 'currentpage', 'pg'))
    _SIZE_KEYS = frozenset(('pagesize', 'size', 'limit', 'perpage', 'rows',
                            'pagecount', 'count'))
    _OBJ_LITERAL_RE = re.compile(r'\{[^{}]{0,800}\}')

    def _collect_request_models(self, text):
        """Mine source for paginated request-model object literals — flat literals
        carrying a page-like AND a size-like key — and store their full key sets.
        These reveal the *optional* body fields (orderBy/order/filters) of a
        search/list endpoint that the server's required-field validation omits.
        Static read only; nothing is sent."""
        if not text:
            return
        for m in self._OBJ_LITERAL_RE.finditer(text):
            keys = set(self._OBJ_KEY_RE.findall(m.group(0)))
            if len(keys) < 3:
                continue
            kl = {k.lower() for k in keys}
            if (kl & self._PAGE_KEYS) and (kl & self._SIZE_KEYS):
                self._page_models.add(frozenset(keys))

    # Path tokens that mark a POST as too dangerous to auto-send, even with an
    # empty body — data loss, code execution or session/system impact. The empty
    # POST probe always skips these (DELETE method is skipped outright too).
    # READ verbs — Probe POST only ever *sends* a request whose path clearly
    # names a read/query operation. This is an allowlist (not a denylist) so an
    # unrecognised or mutating action is never sent — it stays seeded for the
    # Repeater. 1Panel's /hosts/command/search matches on 'search'.
    _READ_POST_PATH = frozenset((
        'search', 'query', 'list', 'get', 'fetch', 'load', 'find', 'filter',
        'page', 'paginate', 'detail', 'details', 'info', 'view', 'show', 'read',
        'count', 'check', 'status', 'exist', 'exists', 'lookup', 'preview',
        'report', 'stat', 'stats', 'statistic', 'statistics', 'summary', 'tree',
        'available', 'all', 'search-all', 'options',
    ))
    # Destructive / state-changing verbs — a second guard: even if a path also
    # contains a read word, these veto the send (e.g. /search/delete).
    _UNSAFE_POST_PATH = frozenset((
        'del', 'delete', 'remove', 'destroy', 'drop', 'purge', 'wipe', 'clear',
        'exec', 'execute', 'run', 'kill', 'stop', 'shutdown', 'reboot',
        'restart', 'reset', 'format', 'uninstall', 'install', 'logout',
        'logoff', 'signout', 'revoke', 'disable', 'deactivate', 'prune',
        'terminate', 'rollback', 'restore', 'upgrade', 'operate',
        'create', 'add', 'new', 'save', 'update', 'edit', 'modify', 'set',
        'enable', 'apply', 'import', 'upload', 'send', 'generate', 'start',
        'deploy', 'bind', 'unbind', 'recover', 'migrate', 'sync', 'renew',
        'issue', 'change', 'rename', 'move', 'copy', 'clone', 'init', 'login',
        # auth / credential side effects — never auto-probed (manual only), even
        # when a path also contains a read word (e.g. /forget-password).
        'signin', 'signup', 'register', 'password', 'passwd', 'pwd', 'forgot',
        'forget', 'verify', 'otp', 'token', 'auth', 'session', 'oauth',
    ))
    # Path tokens that make an auto-GET unsafe even though GET is *nominally* a
    # safe method: real apps wire session-kills, credential side effects and job
    # triggers to GET handlers. A discovered/inferred endpoint whose path names
    # one of these is surfaced as an un-sent node (fireable from the Repeater)
    # instead of being auto-requested. Tokenised + camelCase-aware via
    # _path_tokens, so '/api/logout' and '/api/runBackup' both match.
    _UNSAFE_GET_PATH = frozenset((
        # session / auth lifecycle — a GET here can kill the live session
        'logout', 'signout', 'logoff', 'revoke',
        # credential side effects (reset/verify emails, token rotation)
        'forgot', 'reset', 'verify', 'otp', 'refresh',
        # destructive / state-changing operations
        'delete', 'remove', 'destroy', 'drop', 'purge', 'wipe', 'clear',
        'exec', 'execute', 'run', 'kill', 'stop', 'shutdown', 'reboot',
        'restart', 'format', 'uninstall', 'install', 'terminate',
        'rollback', 'prune', 'deploy', 'disable',
        # job triggers that mutate state or are expensive to run
        'import', 'export', 'sync', 'migrate', 'backup', 'restore',
        'upgrade', 'generate', 'send',
    ))
    # Narrower set for navigation: <a href> targets a careful user would never
    # click (session-kills, explicit destructive actions). Job-noun pages
    # (Backup / Import / Export *views*) are intentionally NOT here — viewing
    # such a page is safe and we want to crawl into it; only the GET that
    # *performs* the action is withheld. Mirrors the DESTRUCTIVE label set.
    _DESTRUCTIVE_PATH = frozenset((
        'delete', 'remove', 'destroy', 'uninstall', 'kill', 'shutdown',
        'reboot', 'restart', 'reset', 'logout', 'logoff', 'signout',
        'drop', 'format', 'prune', 'disable', 'revoke', 'purge', 'wipe',
        'excluir', 'remover', 'apagar', 'sair', 'reiniciar',
    ))

    @staticmethod
    def _path_tokens(url) -> set:
        """Lowercased word tokens of a URL path, split on separators AND camelCase
        boundaries, so 'deleteHost' → {delete, host} and 'getUserList' → {get,
        user, list} are matched the same as '/delete/host'."""
        raw = urlparse(url).path or ''
        toks = set()
        for part in re.split(r'[/_\-.]+', raw):
            for w in re.findall(r'[A-Za-z][a-z]*|\d+', part):
                toks.add(w.lower())
        return toks

    @classmethod
    def _is_unsafe_post(cls, url, method) -> bool:
        """True if sending this could change state — a DELETE/PUT/PATCH, or a path
        naming a destructive/mutating action."""
        if (method or '').upper() in ('DELETE', 'PUT', 'PATCH'):
            return True
        return bool(cls._path_tokens(url) & cls._UNSAFE_POST_PATH)

    @classmethod
    def _is_read_post(cls, url) -> bool:
        """True if the path clearly names a read/query operation — the allowlist
        the default safe-path whitelist is derived from."""
        return bool(cls._path_tokens(url) & cls._READ_POST_PATH)

    @classmethod
    def _is_destructive_send(cls, url, method) -> bool:
        """True if auto-sending this would risk a state change: a DELETE, or a
        path naming a destructive / mutating / credential action. PUT/PATCH are
        allowed when the path is non-destructive (the whitelist still gates
        them). Such requests are surfaced un-sent for the Repeater."""
        if (method or '').upper() == 'DELETE':
            return True
        return bool(cls._path_tokens(url) & cls._UNSAFE_POST_PATH)

    # Static / data / archive / backup file extensions. A path ending in one of
    # these is a file to download, not an action verb — so GETting it has no side
    # effect even when its name contains a word like 'backup'/'export'/'import'.
    # Executable script extensions (.php/.asp/.jsp/.cgi/…) are deliberately absent:
    # e.g. /backup.php could *run* a backup, so it stays gated.
    _STATIC_FILE_EXTS = (
        '.txt', '.html', '.htm', '.xhtml', '.json', '.xml', '.yml', '.yaml',
        '.csv', '.ini', '.conf', '.config', '.cfg', '.env', '.properties',
        '.toml', '.sql', '.db', '.sqlite', '.mdb', '.dump', '.zip', '.tar',
        '.tar.gz', '.tgz', '.gz', '.7z', '.rar', '.bak', '.bak1', '.old',
        '.orig', '.save', '.swp', '.tmp', '.log', '.pem', '.key', '.crt',
        '.inc', '.md', '.pdf', '.gz',
    )

    @classmethod
    def _is_unsafe_get(cls, url) -> bool:
        """True if auto-GETting this path could have a side effect (session-kill,
        credential side effect, destructive / job-trigger op). Used to seed such
        an endpoint un-sent rather than requesting it — GET is only *nominally*
        safe; real apps execute these on GET. A path ending in a static file
        extension is exempt: it names a file to download, not an action."""
        last = (urlparse(url).path or '').rsplit('/', 1)[-1].lower()
        if last.endswith(cls._STATIC_FILE_EXTS):
            return False
        return bool(cls._path_tokens(url) & cls._UNSAFE_GET_PATH)

    def _fuzz_blocks(self, url) -> bool:
        """Whether Manage fuzzer-scan ▸ Safety stops this request (and counts it)."""
        if self.fuzz_safety is None or self.fuzz_safety.allows(url):
            return False
        self.fuzz_blocked += 1
        return True

    def _holds_back_get(self, url) -> bool:
        """Whether this scan keeps an unsafe-looking GET (see _is_unsafe_get) from
        being sent. The Fuzzing scan type doesn't: its job is checking whether paths
        exist, and its Safety list decides which it may request. The Browser scan
        type, which acts on its own while it crawls, always does."""
        return self.scan_type != 'fuzzing' and self._is_unsafe_get(url)

    @classmethod
    def _is_destructive_link(cls, url) -> bool:
        """True if a linked <a href> names a destructive action a careful user
        wouldn't click (Logout / Delete / …). Such links are recorded but never
        navigated to.

        Tightened to avoid skipping ordinary CONTENT pages whose title merely
        contains a verb: a path SEGMENT that carries a hyphen is a human-readable
        slug ('/products/remove-dust-mites', '/blog/how-to-reset-your-router',
        '/help/date-format'), not an action, so it is navigable. A destructive
        link is one whose action lives in a hyphen-free segment (logout, delete,
        delete/42, deleteAccount, delete_user, delete.php) or an explicit
        ?action=delete query. A file-extension content page is always exempt."""
        pu = urlparse(url)
        path = pu.path or ''
        last = path.rsplit('/', 1)[-1].lower()
        if last.endswith(cls._STATIC_FILE_EXTS):
            return False
        for seg in path.split('/'):
            s = seg.strip()
            if not s or '-' in s:          # a hyphenated slug is content, not an action
                continue
            s = s.rsplit('.', 1)[0]        # drop a file extension (delete.php → delete)
            toks = {w.lower() for w in re.findall(r'[A-Za-z][a-z]*|\d+', s)}
            if toks & cls._DESTRUCTIVE_PATH:
                return True
        for vals in parse_qs(pu.query).values():
            if any(v.strip().lower() in cls._DESTRUCTIVE_PATH for v in vals):
                return True
        return False

    @staticmethod
    def _seed_unsafe_get(node: SiteNode):
        """Mark a node as an un-sent GET candidate: its path names an action some
        apps wire to GET (session-kill / job-trigger / credential side effect),
        so we surface the endpoint but never auto-request it. Stays fireable from
        the Repeater."""
        node.req_method = node.req_method or 'GET'
        node.req_url = node.req_url or \
            urlparse(node.url)._replace(fragment='').geturl()
        node.probe_state = 'unsent'
        node.status_code = None
        node.resp_status = None
        node.resp_body = ('(GET endpoint whose path names a state-changing / '
                          'session action; not auto-sent to avoid a side effect '
                          '— edit and send it from the Repeater to test it.)')

    # Heuristic value for a recovered body field, by name. Pagination fields are
    # near-universal and have well-known shapes (page=1, size=10); everything else
    # is left blank for the user to fill. Generic — not tied to any one product.
    @staticmethod
    def _placeholder_for(field: str):
        low = re.sub(r'[_\-]', '', field.lower())
        if low in ('page', 'pagenum', 'pageno', 'pageindex', 'pagenumber',
                   'current', 'currentpage', 'pg', 'offset', 'start', 'from'):
            return 0 if low in ('offset', 'start', 'from') else 1
        if low in ('pagesize', 'size', 'limit', 'perpage', 'count', 'rows',
                   'pagecount', 'take', 'length', 'num', 'number'):
            return 10
        if 'page' in low and 'size' in low:
            return 10
        return ''

    # Go gin/validator text reports the *struct* field path (PascalCase, e.g.
    # "Key: 'Req.Page' Error:Field validation for 'Page' …"), so its names are
    # camelCased to the JSON key. Kept separate from the patterns below because
    # every other framework's message already names the real wire field — which
    # must be used verbatim (e.g. PascalCase-JSON .NET keys).
    _GO_VFIELD_PATTERNS = (
        r"validation for '([^']+)'",
        r"Key:\s*'([^']+)'\s+Error",
    )
    # Free-text patterns whose captured token is the real wire field name —
    # JSON-Schema/AJV, GraphQL and plain-English messages — used as-is.
    _VFIELD_PATTERNS = (
        r"required property '?\"?([A-Za-z_][\w]*)\"?'?",   # JSON-Schema / AJV
        r"Field '([A-Za-z_][\w]*)' of required type",      # GraphQL field
        r"[Aa]rgument \"?([A-Za-z_][\w]*)\"? of type [^ ]+ (?:was not|is required)",
        r"Variable \"\$([A-Za-z_][\w]*)\"[^.]*?(?:required|not provided)",  # GraphQL var
        r"['\"]?([A-Za-z_][\w]*)['\"]?\s+(?:is|are|field is)\s+"
        r"(?:required|missing|mandatory)",                 # "page is required"
    )

    @classmethod
    def _fields_from_validation(cls, body: str, status) -> list:
        """Recover required request-body field names from a server validation
        error — the empty-{} probe makes the server name what it wants. Generic
        across frameworks: Go gin/validator text, DRF/Laravel/ASP.NET `errors`
        maps, Spring/express-validator/AJV `errors` lists, FastAPI/Pydantic
        `detail[].loc`, GraphQL messages and plain `"X is required"` text. Returns
        [] when the response isn't an error, so real data is never misread. Field
        names come from the server — nothing hardcoded."""
        if not body:
            return []
        head = body[:6000]
        # In-body error code (e.g. 1Panel returns HTTP 200 with {"code":400,…}) or
        # HTTP 4xx or validation wording — otherwise this isn't an error response.
        looks_error = bool(
            (isinstance(status, int) and status >= 400)
            or re.search(r'"(?:code|status)"\s*:\s*4\d\d', head)
            or re.search(r'(required|validation|invalid|must be|must not|missing|'
                         r'cannot be blank|expected|not provided|mandatory)',
                         head, re.I))
        if not looks_error:
            return []
        fields, seen = [], set()
        msgs = []                       # free-text messages to scan with patterns

        def add(name, camel=False):
            n = str(name or '').strip()
            if camel:
                # Go validator only: 'Struct.Sub.Field' → leaf, first letter lowered
                # to guess the JSON key (Page → page). Other sources are verbatim,
                # so a genuinely PascalCase JSON field (.NET) is left intact.
                n = n.split('.')[-1]
                if n and n[0].isupper() and not n.isupper():
                    n = n[0].lower() + n[1:]
            if n and n not in seen and re.match(r'^[A-Za-z_]\w*$', n):
                seen.add(n)
                fields.append(n)

        # Structured JSON shapes (most precise — try first).
        try:
            data = json.loads(body)
        except Exception:
            dbg('validation body not JSON; using free-text patterns', cat='scan')
            data = None
        if isinstance(data, (dict, list)):
            containers = data if isinstance(data, list) else [data]
            for d in containers:
                if not isinstance(d, dict):
                    continue
                # FastAPI / Pydantic: detail=[{loc:[kind, field, …], msg:…}].
                det = d.get('detail')
                for e in (det if isinstance(det, list) else []):
                    if isinstance(e, dict):
                        loc_raw = e.get('loc')
                        loc = ([str(x) for x in loc_raw]
                               if isinstance(loc_raw, list) else [])
                        kinds = {'body', 'query', 'path', 'header', 'cookie'}
                        if loc and loc[0].lower() in kinds and len(loc) > 1:
                            add(loc[1])
                        elif loc:
                            add(loc[-1])
                        if e.get('msg'):
                            msgs.append(str(e['msg']))
                # errors: dict (DRF/Laravel/ASP.NET) or list (Spring/express/AJV).
                errs = d.get('errors')
                if isinstance(errs, dict):
                    for k in errs:
                        add(k)
                elif isinstance(errs, list):
                    for e in errs:
                        if isinstance(e, dict):
                            add(e.get('field') or e.get('param')
                                or e.get('name') or '')
                            for mk in ('message', 'msg', 'defaultMessage',
                                       'detail', 'description'):
                                if e.get(mk):
                                    msgs.append(str(e[mk]))
                        elif isinstance(e, str):
                            msgs.append(e)
                # DRF/Laravel top level {field: [msg], …}.
                meta = {'message', 'msg', 'code', 'data', 'status', 'error',
                        'errors', 'detail', 'success', 'type', 'title',
                        'timestamp', 'path', 'traceid'}
                for k, v in d.items():
                    if k.lower() not in meta and isinstance(v, (list, str)):
                        add(k)
                # Plain message strings → scanned with the free-text patterns.
                for mk in ('message', 'msg', 'detail', 'title', 'error',
                           'description'):
                    if isinstance(d.get(mk), str):
                        msgs.append(d[mk])
        # Free-text patterns over the gathered messages AND the raw head (covers
        # non-JSON bodies and any message the structured pass didn't reach). Go
        # validator names are camelCased; all others are taken verbatim.
        blob = ' '.join(msgs) + ' ' + head
        for pat in cls._GO_VFIELD_PATTERNS:
            for m in re.findall(pat, blob):
                add(m, camel=True)
        for pat in cls._VFIELD_PATTERNS:
            for m in re.findall(pat, blob, re.I):
                add(m)
        return fields

    @staticmethod
    def _encode_body(fields: dict, fmt: str):
        """Serialise a field dict as (body_string, content_type) for the chosen
        body encoding — 'form' = application/x-www-form-urlencoded, else JSON."""
        if fmt == 'form':
            return (urlencode({k: ('' if v is None else v)
                               for k, v in fields.items()}),
                    'application/x-www-form-urlencoded')
        return (json.dumps(fields), 'application/json')

    @staticmethod
    def _response_looks_error(node: SiteNode) -> bool:
        """True if the captured response is (or embeds) an error — an HTTP 4xx/5xx,
        or a JSON envelope carrying a 4xx/5xx code (e.g. an HTTP 200 whose body is
        {"code":400,…}, as some frameworks do)."""
        if (node.resp_status or 0) >= 400:
            return True
        return bool(re.search(r'"(?:code|status)"\s*:\s*[45]\d\d',
                              (node.resp_body or '')[:2000]))

    def _probe_post_body(self, node: SiteNode, method, fmt, base):
        """Send the read POST with body encoding `fmt`, then refine the body across
        validation-error rounds: the server's rejection names the fields it wants,
        which we add (pagination fields get sensible generic defaults, the rest
        blank) and re-send, up to the round cap. Returns (clean, recovered): did
        the final response come back non-error, and how many fields were learned.
        Each send is still a read (allowlisted path) — never destructive."""
        seeded = dict(base)
        if seeded:
            body, ct = self._encode_body(seeded, fmt)
        else:
            body, ct = (('' if fmt == 'form' else '{}'),
                        ('application/x-www-form-urlencoded' if fmt == 'form'
                         else 'application/json'))
        self._replay(node, method, node.wire_url, body=body, ct=ct)
        recovered = 0
        for _ in range(self._MAX_BODY_ROUNDS):
            fields = self._fields_from_validation(node.resp_body or '',
                                                  node.resp_status)
            added = []
            for f in fields:
                ph = self._placeholder_for(f)
                if f not in seeded:
                    seeded[f] = ph
                    added.append(f)
                elif seeded[f] in ('', None) and ph != '':
                    seeded[f] = ph        # upgrade a blank value to a typed default
                    added.append(f)
            if not added:                 # server stopped naming new/blank fields
                break
            recovered += len(added)
            node.post_params = {f: [str(v)] for f, v in seeded.items()}
            self._log(f'  POST body fields ({fmt}) from validation error: '
                      + ', '.join(seeded))
            body, ct = self._encode_body(seeded, fmt)
            self._replay(node, method, node.wire_url, body=body, ct=ct)
        return (not self._response_looks_error(node)), recovered

    def _enrich_post_body(self, node: SiteNode, method, fmt):
        """After a search/list POST is confirmed working (a clean response), add
        its *optional* body fields — recovered from source request-models that
        include every confirmed field — so the node/Repeater shows the full
        parameter surface (orderBy, order, filters, search term) the server never
        names in a required-field-only error. The extras are verified with one
        send: if they're accepted they're kept; if they break the request the
        working body is restored and they're still surfaced as candidates. Still a
        read on an allowlisted path — never destructive."""
        # Anchor on the body we just sent successfully — parse it back so values
        # keep their real JSON types (page=1, not "1", which a typed backend would
        # reject). Form bodies are all-string, so fall back to post_params there.
        working = {}
        try:
            d = json.loads(node.req_body or '')
            if isinstance(d, dict):
                working = d
        except Exception:
            dbg('working body not JSON; using post_params', cat='scan')
            working = {k: (v[0] if isinstance(v, list) and v else '')
                       for k, v in (node.post_params or {}).items()}
        if not working:
            return                       # nothing confirmed to anchor a model to
        want = {k.lower() for k in working}
        extras: dict = {}
        for keys in self._page_models:
            if want <= {k.lower() for k in keys}:
                for k in keys:
                    if (k.lower() not in want
                            and k.lower() not in {e.lower() for e in extras}):
                        extras[k] = self._placeholder_for(k)
        if not extras:
            return
        enriched = dict(working)
        enriched.update(extras)
        self._log('  POST optional fields from source model: '
                  + ', '.join(extras))
        body, ct = self._encode_body(enriched, fmt)
        self._replay(node, method, node.wire_url, body=body, ct=ct)
        if self._response_looks_error(node):
            # Extras rejected (strict unknown-field handling) — restore the working
            # 200 response, but keep the optional names visible for manual testing.
            wbody, wct = self._encode_body(working, fmt)
            self._replay(node, method, node.wire_url, body=wbody, ct=wct)
            node.post_params = {**{k: [str(v)] for k, v in working.items()},
                                **{k: [''] for k in extras}}
        else:
            node.post_params = {k: [str(v)] for k, v in enriched.items()}

    def _maybe_probe_post(self, node: SiteNode):
        """Auto-probe a discovered, not-yet-sent non-GET endpoint to capture its
        real response and recover its parameters (required fields via validation
        errors, optional fields like orderBy via source models) — using the
        best-known body, or an empty body to make the server name its fields.

        Sent only when the path is permitted by the safe-path whitelist (default:
        read/query verbs) AND is not destructive (delete/exec/credential ops/
        DELETE method are always withheld for the Repeater). Any non-GET method
        qualifies. Each auto-probed path is recorded on the live whitelist."""
        if node.probe_state != 'unsent':
            return
        method = (node.req_method or 'POST').upper()
        if method in ('GET', 'HEAD'):
            return                       # GET endpoints are handled elsewhere
        # The real request URL — never the graph key (a proxied non-GET node is
        # keyed 'url [METHOD]'; whitelist/destructive checks and the send all
        # need the clean URL).
        url = node.wire_url
        # An exact (non-glob) whitelist entry the user typed overrides the
        # destructive veto — a deliberate opt-in to auto-send that path.
        explicit = (self.whitelist is not None
                    and self.whitelist.is_explicit(url))
        if self._is_destructive_send(url, method) and not explicit:
            dbg_warn('POST auto-probe withheld', cat='scan', method=method,
                     why='destructive path/method')
            self._log(f'  probe withheld (destructive path/method): '
                      f'{method} {url[:60]}')
            return
        if not self._interaction_allowed(url):
            dbg_warn('POST auto-probe withheld', cat='scan', method=method,
                     why='not on safe-path list')
            self._log(f'  probe withheld (by the safe-path list): '
                      f'{method} {url[:60]}')
            return
        if explicit:
            self._log(f'  probe (whitelist override): {method} {url[:60]}')
        # Record this path on the live whitelist (auditable; counts as allowed).
        if self.whitelist is not None and self.whitelist.add(url):
            self._log(f'  safe list += {self.whitelist._path_of(url)[:60]}')
        dbg_info('POST auto-probe (read verb)', cat='scan', method=method)
        self._log(f'  probe (read): {method} {url[:60]}')
        ct = (node.content_type or '').lower()
        # multipart (file uploads) — never synthesise a body; just capture one
        # response with whatever we already have, and don't run recovery.
        if 'multipart' in ct:
            self._replay(node, method, url,
                         body=node.req_body or '', ct=node.content_type or '')
            return
        # Pre-known body fields: a JSON template (spec/source) or recovered params.
        base = {}
        try:
            d = json.loads(node.req_body or '')
            if isinstance(d, dict):
                base.update(d)
        except Exception:
            dbg('pre-known probe body not JSON', cat='scan')
        for k, v in (node.post_params or {}).items():
            base.setdefault(k, v[0] if isinstance(v, list) and v else '')
        # Try the declared body encoding first; fall back to the other only when an
        # attempt is rejected with nothing learned (a JSON-only loop would miss a
        # form-encoded endpoint, and vice-versa). The validation-error parser reads
        # the *response*, so it's encoding-agnostic. Dynamic and non-destructive.
        encodings = (('form', 'json') if 'x-www-form-urlencoded' in ct
                     else ('json', 'form'))
        win_fmt, win_clean = None, False
        for fmt in encodings:
            clean, recovered = self._probe_post_body(node, method, fmt, base)
            if clean or recovered:
                win_fmt, win_clean = fmt, clean
                break                    # got data, or learned the fields → done
        # With a confirmed working body, enrich it with the endpoint's optional
        # fields recovered from source request-models (orderBy/order/filters).
        if win_clean and win_fmt:
            self._enrich_post_body(node, method, win_fmt)

    @staticmethod
    def _mark_redirect(node: SiteNode):
        """If the captured response was a 3xx, classify the node as 'redirect'."""
        if 300 <= (node.resp_status or 0) < 400:
            node.node_type = 'redirect'

    @staticmethod
    def _sig(body: str) -> str:
        """Stable signature of an HTML body (whitespace- & nonce-insensitive)."""
        if not body:
            return ''
        b = re.sub(r'nonce="[^"]*"', '', body)
        b = re.sub(r'\s+', ' ', b).strip()
        return hashlib.md5(b.encode('utf-8', 'ignore')).hexdigest()

    @staticmethod
    def _is_noise(url: str) -> bool:
        """True if the URL matches a known-noise path (realtime transports,
        dev-server churn) that should never be recorded as an endpoint."""
        low = url.lower()
        return any(p in low for p in NOISE_PATHS)

    def _is_spa_fallback(self, node: SiteNode) -> bool:
        """True if a response looks like the app's HTML shell / a route fallback
        rather than a real data endpoint (generic across frameworks).

        For API discovery, ANY HTML is treated as the shell (an endpoint should
        return data, not a page). The Fuzzing scan type is the exception: its whole
        job is to surface files/pages, so HTML is kept — only responses matching
        the learned catch-all soft-404 shell (`shell_hash`, set by `_learn_soft404`)
        are dropped, so real distinct pages like /admin/ survive while a 200-for-
        everything SPA still doesn't flood the graph."""
        ct = (node.content_type or '').lower()
        is_html = ct.startswith('text/html') or ct.startswith('application/xhtml')
        if is_html and self.scan_type != 'fuzzing':
            return True
        if self.shell_hash and node.resp_body and \
                self._sig(node.resp_body) == self.shell_hash:
            return True
        return False

    def _learn_soft404(self, base_url):
        """Fuzzing baseline: probe a guaranteed-nonexistent path to see whether the
        server answers unknown URLs with a catch-all 200 'shell' (SPA soft-404). If
        so, record its signature as `shell_hash` so fuzzing drops only pages
        identical to it and keeps real, distinct pages. No node is emitted; a true
        404 leaves `shell_hash` None (the server distinguishes missing paths)."""
        if self.shell_hash is not None or not REQUESTS_AVAILABLE:
            return
        rnd = uuid.uuid4().hex[:16]
        probe = urljoin(base_url, f'/{rnd}-doesnotexist-{rnd}')
        node = SiteNode(probe, node_type='page', parent_url=None)
        try:
            self._capture_http(node, probe)
        except Exception:
            dbg_warn('soft-404 baseline probe failed', cat='scan')
            return
        if node.resp_status == 200 and node.resp_body:
            self.shell_hash = self._sig(node.resp_body)
            self._log('Fuzz: catch-all soft-404 shell detected — distinct pages '
                      'still kept, shell duplicates dropped.')

    # Response Content-Types that mark a node as a downloadable file / media
    # asset rather than a real (data-returning) API. Used to relabel an 'endpoint'
    # node whose URL looked dynamic (a /<uuid> or /<id> resource path) but
    # whose response is actually a binary blob — e.g. /api/v1/files/<uuid>
    # serving an image. The 'endpoint' label is reserved for endpoints that return
    # data (JSON/XML/text); everything binary is a 'file'.
    _ASSET_CT = ('image/', 'video/', 'audio/', 'font/', 'model/',
                 'application/octet-stream', 'application/pdf',
                 'application/zip', 'application/gzip', 'application/x-gzip',
                 'application/x-tar', 'application/x-7z-compressed',
                 'application/x-rar', 'application/x-bzip',
                 'application/vnd.ms-', 'application/vnd.openxmlformats',
                 'application/msword', 'application/x-font')

    @classmethod
    def _is_asset_response(cls, node: SiteNode) -> bool:
        """True when the captured response is a binary/media file (image, video,
        font, archive, document, …) rather than a data API. The Content-Type is
        authoritative: a /files/<uuid> path can look like a REST resource yet
        actually serve an image, so the URL alone can't decide this."""
        ct = (node.content_type or '').split(';', 1)[0].strip().lower()
        return bool(ct) and ct.startswith(cls._ASSET_CT)

    def _discover_assets(self, node: SiteNode, domain, observed=None):
        """Find JS bundles + API endpoints for the current page and emit them as
        'script' / 'endpoint' nodes linked to the page (APIs found inside a bundle
        are linked to that bundle).

        Sources, richest first: requests captured from live traffic via the
        fetch/XHR instrumentation (real method + body params), then XHR/fetch
        URLs from the Performance API, then endpoints merely guessed from
        HTML/JS text. The first two are trusted; guessed ones are kept only if
        their response looks like real data — not the HTML shell — which filters
        out catch-all route fallbacks generically."""
        page_url = node.url
        dbg_info('asset/endpoint discovery for page', cat='scan')
        if observed is None:
            observed = self._collect_api_calls(domain)
        # Learn the API base prefix from real traffic (e.g. '/api/v1') so source
        # paths written relative to it can be relocated to their true URL later.
        self._learn_api_bases_from_observed(observed)

        # norm(url) -> record. 'rec' carries everything we know about the call.
        api_src: dict = {}

        def add(url, parent, obs, method='GET', params=None, body='', ct='',
                status=None, resp_body='', req_headers=None, resp_headers=None):
            """Record a candidate endpoint in api_src, keyed by normalised URL.
            Skips noise and static assets; an observed call upgrades a previously
            inferred one (and a known method/params upgrades an assumed GET)."""
            if self._is_noise(url):
                return
            # A static asset (CSS/JS/image/font/…) is never an API node — those
            # belong to 'script'/'file'. Data formats (.json/.xml) are NOT in
            # _ASSET_EXT, so real data endpoints still pass.
            if (urlparse(url).path or '').lower().endswith(self._ASSET_EXT):
                return
            key = self._norm(url)
            new = {'url': url, 'parent': parent, 'observed': obs,
                   'method': method, 'params': params or {}, 'body': body, 'ct': ct,
                   'status': status, 'resp_body': resp_body,
                   'req_headers': req_headers or {}, 'resp_headers': resp_headers or {}}
            cur = api_src.get(key)
            if cur is None:
                api_src[key] = new
            else:
                # Upgrade with better information: observed beats inferred, and a
                # known method/params beats an assumed GET with none.
                if obs and not cur['observed']:
                    cur.update(new)
                elif obs == cur['observed'] and params and not cur['params']:
                    cur.update({'method': method, 'params': params,
                                'body': body, 'ct': ct})

        # 1) Instrumented live traffic — real method + body params, plus the
        #    exact request/response headers and the response the browser received.
        for o in observed:
            add(o['url'], page_url, True, o['method'], o['params'],
                o.get('body', ''), o.get('ct', ''),
                o.get('status'), o.get('resp_body', ''),
                o.get('req_headers'), o.get('resp_headers'))
        # 2) Performance API — URLs only (method assumed GET).
        for ep in self._collect_api_perf(domain):
            add(ep, page_url, True)
        # 3) Inferred from the page text.
        try:
            html = self.driver.page_source
        except Exception:
            dbg_warn('reading page source for endpoint mining failed', cat='scan')
            html = ''
        for ep, method in self._endpoints_from_text(html, page_url, domain).items():
            add(ep, page_url, False, method=method)
        # 3b) HTML forms are first-class data-out: promote each non-GET form's
        #    action into a POST endpoint with its field names as params (A). The
        #    request is NEVER auto-sent (POST isn't in _SAFE_REPLAY), so this only
        #    surfaces the endpoint — it doesn't trigger the form.
        for f in (node.forms or []):
            fm = (f.get('method') or 'GET').upper()
            action = f.get('action')
            if not action:
                continue
            params = {i.get('name'): '' for i in f.get('inputs', [])
                      if i.get('name')}
            if fm == 'GET':
                # A GET form's surface is its action carrying the field names as
                # query params (the classic ?q= search). Build that URL so the
                # endpoint AND its params are crawled/replayable — exactly what
                # submitting the empty form would request. (Safe: it's a GET.)
                gurl = action
                if params:
                    sep = '&' if urlparse(action).query else '?'
                    gurl = action + sep + urlencode(params)
                add(gurl, page_url, False, method='GET', params=params)
                continue
            add(action, page_url, False, method=fm, params=params)
        # 4) Mine the bodies of responses we already captured (linked-resource /
        #    HATEOAS URLs inside JSON or XML) — surfaces sibling endpoints
        #    without sending anything new. Resolved against the API's own URL.
        for o in observed:
            body = o.get('resp_body', '') or ''
            if not body:
                continue
            src = o.get('url') or page_url
            for ep, method in self._endpoints_from_text(body, src, domain).items():
                add(ep, src, False, method=method)

        # JS bundles (observed resources; also scanned for inferred endpoints)
        for js_url in self._collect_scripts(page_url, domain):
            if not self.running or len(self.assets) >= self.max_assets:
                break
            if self._is_noise(js_url):
                continue
            jnorm = self._norm(js_url)
            if jnorm in self.assets or jnorm in self.visited:
                continue
            self.assets.add(jnorm)
            jnode = SiteNode(js_url, node_type='script', parent_url=page_url)
            jq = urlparse(js_url).query
            if jq:
                jnode.get_params = parse_qs(jq, keep_blank_values=True)
            self._capture_http(jnode, js_url)
            self._mark_redirect(jnode)
            eps = self._endpoints_from_text(jnode.resp_body or '', page_url,
                                            domain, from_source=True)
            # Source maps: if this bundle ships one, the original (unminified)
            # source recovers far more endpoints AND readable `.post(url, {…})`
            # bodies than the minified bundle. Fetching a .map is a plain GET —
            # non-destructive. Skipped in Stealth and bounded per scan.
            src = self._fetch_source_map(js_url, jnode.resp_body or '')
            if src:
                meps = self._endpoints_from_text(src, page_url, domain,
                                                 from_source=True)
                for ep, method in meps.items():
                    eps.setdefault(ep, method)
                for ep, names in self._post_bodies_from_source(
                        src, page_url, domain).items():
                    add(ep, js_url, False, method='POST',
                        params={n: '' for n in names})
                    # Carry the recovered body field names onto the relative path
                    # too, so the post-crawl base relocation seeds the same body
                    # at the endpoint's real URL (e.g. under '/api/v1').
                    rp = urlparse(ep).path
                    if rp.startswith('/') and not rp.startswith('//'):
                        rec = self._mined_rel.setdefault(
                            rp, {'method': 'POST', 'params': {}})
                        rec['method'] = 'POST'
                        rec['params'].update({n: '' for n in names})
            jnode.links = sorted(eps)
            jnode.scanned = True
            self._log(f'  JS bundle: {js_url[:60]}  ({len(eps)} endpoint hints'
                      + ('  +sourcemap' if src else '') + ')')
            if self.on_node:
                self.on_node(jnode)
            for ep, method in eps.items():
                add(ep, js_url, False, method=method)

        # API endpoints. Processed as a worklist (not a flat loop) so that data
        # we fetch can reveal more endpoints: when a freshly captured response is
        # real JSON/XML, its body is mined for linked/sibling endpoints (HATEOAS,
        # embedded resource URLs) and they're folded back in. Bounded by
        # max_assets and a mining-depth cap so it can't run away, and SPA-shell /
        # asset responses are never mined.
        MAX_MINE_DEPTH = 2
        pending = deque(api_src.keys())
        while pending:
            if not self.running or len(self.assets) >= self.max_assets:
                break
            rec = api_src.get(pending.popleft())
            if rec is None:
                continue
            enorm = self._norm(rec['url'])
            if enorm in self.assets or enorm in self.visited:
                continue
            self.assets.add(enorm)
            anode = SiteNode(rec['url'], node_type='endpoint', parent_url=rec['parent'])
            self._capture_observed(anode, rec)
            # Authenticated scan: an API endpoint behind auth (401/403) prompts
            # for a credential once per host, then re-captures authenticated.
            if self._maybe_prompt_auth(anode, rec['url']):
                self._capture_observed(anode, rec)
            # Auto-probe a not-yet-sent non-GET endpoint (allowlisted + non-
            # destructive) to capture its response and recover its parameters.
            self._maybe_probe_post(anode)
            # Endpoints we actually observed are ground truth — always kept.
            # Guessed ones are dropped if they just return the HTML shell (the
            # catch-all route), detected automatically.
            if not rec['observed'] and self._is_spa_fallback(anode):
                continue
            self._mark_redirect(anode)
            # Authoritative reclassify: a dynamic-looking URL (/files/<uuid>)
            # that actually serves a binary blob (image/video/font/pdf/…) is a
            # file download, not an API — decided by the response Content-Type.
            if anode.node_type == 'endpoint' and self._is_asset_response(anode):
                anode.node_type = 'file'
            anode.scanned = True
            mp = f"{rec['method']} " if rec['method'] != 'GET' else ''
            label = 'File' if anode.node_type == 'file' else 'API'
            self._log(f'  {label} endpoint: {mp}{rec["url"][:64]}')
            if self.on_node:
                self.on_node(anode)
            # Recursively mine real data responses (JSON/XML) for more endpoints.
            # Only genuine API nodes with a non-shell body, bounded by depth.
            depth = rec.get('depth', 0)
            if (anode.node_type == 'endpoint' and depth < MAX_MINE_DEPTH
                    and anode.resp_body and not self._is_spa_fallback(anode)):
                known = set(api_src)
                for ep, method in self._endpoints_from_text(
                        anode.resp_body, anode.url, domain).items():
                    add(ep, anode.url, False, method=method)
                for nk in set(api_src) - known:
                    api_src[nk]['depth'] = depth + 1
                    pending.append(nk)
        dbg_ok('asset/endpoint discovery done', cat='scan',
               candidates=len(api_src), observed=len(observed or []))

    # Cap on active API-probe requests per host so Aggressive wordlist fuzzing
    # can't balloon into thousands of requests against a single host.
    _MAX_PROBES = 1200
    # Max validation-error → re-send rounds when recovering a POST body, so a
    # server that keeps naming new required fields can't loop indefinitely.
    _MAX_BODY_ROUNDS = 4

    def _probe_get(self, url, parent_url, confirmed=True):
        """Send one safe GET probe for an endpoint-discovery candidate. If the
        response proves the path exists, create + emit a node and return it;
        otherwise return None. Drops only 404/410/501 and the SPA HTML shell
        (catch-all routes). 401/403 and every other status are KEPT — the status
        and body are exactly what the user wants to see and analyse.

        `confirmed` marks paths that are actually disclosed by the site (links,
        specs, robots.txt/sitemap) vs blind wordlist guesses. A blind guess at a
        destructive-looking GET path can be neither sent (side effects) nor
        confirmed, so it is skipped rather than seeded as a speculative node —
        disclosed destructive paths still get surfaced un-sent for review. The
        Fuzzing scan type sends them all (see _holds_back_get)."""
        if self._fuzz_blocks(url):
            return None
        norm = self._norm(url)
        if norm in self.visited or norm in self.assets:
            return None
        if not confirmed and self._holds_back_get(url):
            return None
        self.assets.add(norm)
        node = SiteNode(url, node_type='endpoint', parent_url=parent_url)
        # GET is only nominally safe: a path naming a session-kill / job-trigger
        # / credential side effect is surfaced un-sent rather than requested.
        if self._holds_back_get(url):
            self._seed_unsafe_get(node)
            node.scanned = True
            self._log(f'  Probe seeded (unsafe GET, not sent): {url[:64]}')
            if self.on_node:
                self.on_node(node)
            return node
        self._capture_http(node, url)
        # Authenticated scan: a probe that hits an auth wall prompts once per
        # host, then re-probes authenticated so the kept node reflects real access.
        if self._maybe_prompt_auth(node, url):
            self._capture_http(node, url)
        st = node.resp_status
        if st is None:
            return None
        if st == 404:
            self._probe_missing.add(norm)
            self._emit_not_found(node)
            return None
        if st in (410, 501):
            return None
        if st == 200 and self._is_spa_fallback(node):
            # The app's catch-all page: as missing as a 404 for going deeper, or a
            # site answering 200 to everything would turn Skip 404 into a full sweep.
            self._probe_missing.add(norm)
            return None
        self._mark_redirect(node)
        # A dynamic-looking path that actually serves a binary blob (image/
        # font/pdf/…) is a file download, not an API — decided by Content-Type.
        if node.node_type == 'endpoint' and self._is_asset_response(node):
            node.node_type = 'file'
        node.scanned = True
        self._log(f'  Probe hit [{st}]: {url[:64]}')
        if self.on_node:
            self.on_node(node)
        return node

    def _emit_not_found(self, node: SiteNode):
        """Show a 404 probe in Site Structure (Options ▸ Show 404). A sweep is mostly
        these, so only the start of each body is kept in memory, and the caller still
        reports a miss: nothing should mine it or treat it as a find."""
        node.probe_miss = True
        node.scanned = True
        if isinstance(node.resp_body, (str, bytes)):
            node.resp_body = node.resp_body[:PROBE_MISS_BODY_MAX]
        node.resp_bytes = None
        if self.on_node:
            self.on_node(node)

    def _emit_spec_endpoint(self, rec):
        """Emit an endpoint recovered from an OpenAPI/Swagger spec. GET endpoints
        are confirmed with a safe GET probe; POST/PUT/PATCH/DELETE are seeded as
        'unsent' nodes carrying the method + body params + a JSON body template
        so the user can edit and fire them from the Repeater — nothing with a
        side effect is ever sent here. De-duplicated against already-seen URLs."""
        url = rec['url']
        norm = self._norm(url)
        if (norm in self.visited or norm in self.assets
                or len(self.assets) >= self.max_assets or not self.running):
            return None
        if self._fuzz_blocks(url):
            return None
        self.assets.add(norm)
        node = SiteNode(url, node_type='endpoint', parent_url=rec['parent'])
        obs_rec = {
            'url': url, 'parent': rec['parent'], 'observed': False,
            'method': rec['method'], 'params': rec.get('params') or {},
            'body': rec.get('body', ''), 'ct': rec.get('ct', ''),
            'status': None, 'resp_body': '',
            'req_headers': ({'Content-Type': rec['ct']} if rec.get('ct') else {}),
            'resp_headers': {},
        }
        self._capture_observed(node, obs_rec)
        # Auth-gated host: prompt once, then re-capture so a GET reflects real
        # access (a seeded POST is unaffected — it isn't sent).
        if self._maybe_prompt_auth(node, url):
            self._capture_observed(node, obs_rec)
        # Auto-probe the seeded non-GET endpoint (with its spec body) to capture
        # a real response and recover params — allowlisted + non-destructive only.
        self._maybe_probe_post(node)
        # A GET that just returns the SPA shell is a catch-all, not a real
        # endpoint — drop it (POST seeds have no response, so this never trips).
        if rec['method'] in self._SAFE_REPLAY and self._is_spa_fallback(node):
            self.assets.discard(norm)
            return None
        self._mark_redirect(node)
        if node.node_type == 'endpoint' and self._is_asset_response(node):
            node.node_type = 'file'
        node.scanned = True
        mp = f"{rec['method']} " if rec['method'] != 'GET' else ''
        np = len(rec.get('params') or {})
        self._log(f'  Spec endpoint: {mp}{url[:60]}'
                  + (f'  ({np} body param{"s" if np != 1 else ""})' if np else ''))
        if self.on_node:
            self.on_node(node)
        return node

    def _base_is_live(self, url) -> bool:
        """Lightweight existence check for an API base, INDEPENDENT of the probe
        dedup set (`assets`) — so a base an earlier step already probed (e.g. the
        well-known pass hits '/api/') is still evaluated instead of looking dead.
        Sends one throwaway GET; True unless it 404s or returns the SPA shell. No
        node is emitted and `assets` is untouched."""
        if self._fuzz_blocks(url):
            return False
        node = SiteNode(url, node_type='endpoint', parent_url=None)
        try:
            self._capture_http(node, url)
        except Exception:
            dbg_warn('api base liveness probe failed', cat='scan')
            return False
        st = node.resp_status
        if st is None or st in (404, 410, 501):
            return False
        return not self._is_spa_fallback(node)

    def _probe_common_files(self, domain, fire):
        """Probe the common static / metadata / exposure files (robots.txt,
        sitemap.xml, .git/HEAD, …) a directory fuzzer should always check, then
        mine robots.txt (Disallow/Allow/Sitemap) and any sitemap (<loc>) for the
        further same-host paths they disclose and fire those too. `fire(path)`
        emits one bounded GET probe and returns its node (or None)."""
        for path in COMMON_FILES:
            node = fire(path)
            if node is None or not getattr(node, 'resp_body', ''):
                continue
            low_url = node.url.lower()
            if low_url.rstrip('/').endswith('robots.txt'):
                self._mine_robots(node, domain, fire)
            elif 'sitemap' in low_url and low_url.endswith(('.xml', '.xml.gz')):
                self._mine_sitemap(node, domain, fire, depth=1)
            elif low_url.endswith('/.git/config'):
                self._mine_git_config(node, domain, fire)
            elif low_url.endswith('/.git/index'):
                self._mine_git_index(node, domain, fire)
            elif low_url.endswith('/.svn/entries'):
                self._mine_svn_entries(node, domain, fire)

    def _mine_robots(self, node, domain, fire):
        """Fire the paths a robots.txt discloses (Disallow/Allow) and recurse into
        any `Sitemap:` URLs it points at (same host, bounded). Parsing is the pure
        parse_robots(); this only fires the bounded probes."""
        parsed = parse_robots(node.resp_body or '')
        dbg_info('mining robots.txt', cat='scan', paths=len(parsed['paths']),
                 sitemaps=len(parsed['sitemaps']))
        for p in parsed['paths'][:50]:
            if not self.running:
                break
            fire(p)
        for sm in parsed['sitemaps'][:5]:
            if urlparse(sm).netloc not in ('', domain):
                continue
            n = fire(sm)
            if n is not None and getattr(n, 'resp_body', ''):
                self._mine_sitemap(n, domain, fire, depth=1)

    def _mine_sitemap(self, node, domain, fire, depth=1):
        """Fire same-host URLs listed in a sitemap's <loc> entries (bounded, via the
        pure parse_sitemap()). A <sitemapindex> recurses one level into its child
        sitemaps."""
        parsed = parse_sitemap(node.resp_body or '')
        dbg_info('mining sitemap', cat='scan', locs=len(parsed['locs']),
                 is_index=parsed['is_index'])
        count = 0
        for loc in parsed['locs']:
            if not self.running or count >= 80:
                break
            if urlparse(loc).netloc not in ('', domain):
                continue
            n = fire(loc)
            count += 1
            if parsed['is_index'] and depth > 0 and n is not None \
                    and getattr(n, 'resp_body', ''):
                self._mine_sitemap(n, domain, fire, depth - 1)

    def _mine_git_config(self, node, domain, fire):
        """Log the remote repository URLs a leaked .git/config discloses, and fire
        the .git/index (the file list) if present (feature #6 VCS discovery)."""
        for url in parse_git_config(node.resp_body or ''):
            self._log(f'  .git/config remote: {url[:100]}')
        fire('/.git/index')

    def _mine_git_index(self, node, domain, fire):
        """Fire the tracked file paths a leaked .git/index records — the exact
        source files on the server (bounded)."""
        raw = getattr(node, 'resp_bytes', None)
        if raw is None:
            raw = (node.resp_body or '')
        for rel in parse_git_index(raw)[:80]:
            if not self.running:
                break
            if rel and '..' not in rel:
                fire('/' + rel.lstrip('/'))

    def _mine_svn_entries(self, node, domain, fire):
        """Fire the child names an old-format .svn/entries file lists (bounded)."""
        for name in parse_svn_entries(node.resp_body or '')[:80]:
            if not self.running:
                break
            if name and '/' not in name and name not in ('.', '..'):
                fire('/' + name)

    def _probe_api_endpoints(self, domain, parent_url):
        """Active, unauthenticated content discovery — the engine of the Fuzzing
        scan type (the Browser scanner never calls this; it only navigates). Probes
        common/metadata files (robots/sitemap, mined for more paths), high-signal
        spec/well-known paths, then a comprehensive directory/file/API wordlist —
        all scope-gated, with breadth and probe budget scaled by the intensity
        mode (Stealth quiet, Aggressive wide). A swagger/openapi hit is mined for
        its full endpoint list."""
        if not self.running or not REQUESTS_AVAILABLE:
            return
        base_root = f'{urlparse(parent_url).scheme or "https"}://{domain}/'
        probes = 0
        # The Fuzzing scan type is a dedicated content-discovery sweep, so it gets
        # a far larger probe budget than a browser-side API probe, scaled by the
        # intensity mode (Stealth stays quiet, Aggressive goes wide).
        max_probes = ({'Stealth': 1000, 'Normal': 5000, 'Aggressive': 10000}
                      .get(self.mode, 5000)
                      if self.scan_type == 'fuzzing' else self._MAX_PROBES)

        def fire(path, confirmed=True):
            """Probe one path under the host root, honouring the probe budget,
            asset cap and stealth throttle. `confirmed=False` marks a blind
            wordlist guess (a destructive-looking one is then skipped, not seeded).
            Returns the created node or None."""
            nonlocal probes
            if (not self.running or probes >= max_probes
                    or len(self.assets) >= self.max_assets):
                return None
            full = urljoin(base_root, str(path).lstrip('/'))
            if not self._in_scope(full):       # honour the user's scope
                return None
            probes += 1
            self._throttle()
            return self._probe_get(full, parent_url, confirmed=confirmed)

        dbg_info('API endpoint probe sweep start', cat='scan', mode=self.mode,
                 max_probes=max_probes, scan_type=self.scan_type)
        self._log(f'API probe ({self.mode}): {domain}')
        # 0) Common static / metadata / exposure files (all modes) — robots.txt,
        #    sitemap.xml, and friends, which the endpoint wordlist alone misses.
        #    robots.txt and any sitemap are then mined for the further paths they
        #    disclose, so the fuzzer finds the most files in every mode.
        self._probe_common_files(domain, fire)
        # 1) High-signal well-known / spec / discovery paths (Normal + Aggressive).
        for path in API_PROBE_WELLKNOWN:
            node = fire(path)
            # A spec document lists the whole API — mine it and probe each
            # same-host endpoint it names (one level, no recursion).
            if node is not None and node.node_type == 'endpoint' and node.resp_body:
                low = node.url.lower()
                ct = (node.content_type or '').lower()
                if ('json' in ct or 'yaml' in ct or 'xml' in ct
                        or any(s in low for s in ('swagger', 'openapi',
                                                  'api-docs', 'schema'))):
                    # Structured parse first: recovers each operation's METHOD and
                    # request-body schema (seeds a fuzzable POST body, nothing
                    # sent). Then the URL-regex pass fills in anything it missed.
                    for rec in self._parse_openapi_spec(
                            node.resp_body, node.url, domain):
                        if urlparse(rec['url']).netloc == domain:
                            self._emit_spec_endpoint(rec)
                    for ep in self._endpoints_from_text(
                            node.resp_body, node.url, domain):
                        if urlparse(ep).netloc == domain:
                            fire(ep)
        # 2) Wordlist fuzzing — Aggressive, or any intensity in the Fuzzing scan
        #    type. Content discovery for things nothing links to: directories /
        #    pages (self.fuzz_words), files by stem×extension (FUZZ_FILE_STEMS), and API
        #    resources under live API bases (API_PROBE_WORDLIST). Paced by the
        #    mode's throttle (slow in Stealth), bounded by probe budget/asset cap.
        if self.scan_type == 'fuzzing' or self.mode == 'Aggressive':
            # 2a) Detect which API bases actually exist FIRST, via a dedup-
            #     independent liveness check (an earlier step may already have
            #     probed '/api/', which would otherwise make fire() see it as a
            #     dead duplicate and skip its whole wordlist).
            live_bases = ['/']
            for b in API_PROBE_BASES:
                if b == '/' or probes >= max_probes:
                    continue
                probes += 1
                self._throttle()
                if self._base_is_live(urljoin(base_root, b.lstrip('/'))):
                    live_bases.append(b)
            # 2b) Directory / page names at the web root (e.g. /admin, /backup), and
            #     their subfolder + extension combinations when asked for. The whole
            #     wordlist is explicitly requested, so the probe budget and the asset cap (every
            #     probed path counts towards it, found or not) grow by exactly their
            #     number instead of cutting them short, leaving the other steps' share.
            n_paths = fuzz_path_count(self.fuzz_words, self.fuzz_depth, self.fuzz_exts)
            extra = n_paths + len(FUZZ_FILE_STEMS) * len(self.fuzz_exts)
            max_probes += extra
            self.max_assets += extra
            is_missing = None
            if self.fuzz_mode == 'skip404':
                is_missing = lambda p: (self._norm(urljoin(base_root, p.lstrip('/')))
                                        in self._probe_missing)
            self._log(f'Fuzz ({self.mode}): {"up to " if is_missing else ""}'
                      f'{n_paths} dirs/pages ({self.fuzz_depth} subfolder level(s), '
                      f'{len(self.fuzz_exts)} extension(s))')
            for path in fuzz_paths(self.fuzz_words, self.fuzz_depth, self.fuzz_exts,
                                   is_missing):
                if (not self.running or probes >= max_probes
                        or len(self.assets) >= self.max_assets):
                    break
                fire(path, confirmed=False)            # blind guess
            # 2c) Files: common stems × extensions at the root (config.php,
            #     backup.zip, db.sql, …). The chosen extensions, else breadth by mode.
            exts = self.fuzz_exts or (
                FUZZ_EXTENSIONS[:FUZZ_EXT_CORE] if self.mode == 'Stealth'
                else FUZZ_EXTENSIONS if self.mode == 'Aggressive'
                else FUZZ_EXTENSIONS[:FUZZ_EXT_MED])
            self._log(f'Fuzz ({self.mode}): {len(FUZZ_FILE_STEMS)} file stems '
                      f'× {len(exts)} extensions')
            for stem in FUZZ_FILE_STEMS:
                if not self.running or probes >= max_probes:
                    break
                for ext in exts:
                    if not self.running or probes >= max_probes:
                        break
                    fire('/' + stem + ext, confirmed=False)
            # 2d) API resource wordlist under the live bases found in 2a.
            self._log(f'Fuzz ({self.mode}): API wordlist '
                      f'({len(API_PROBE_WORDLIST)} words)')
            for b in live_bases:
                for word in API_PROBE_WORDLIST:
                    if not self.running or probes >= max_probes:
                        break
                    fire(b + word, confirmed=False)   # blind guess
        # 3) Relocate source-mined relative API paths under each detected base
        #    (Normal + Aggressive). The frontend writes calls relative to axios's
        #    baseURL (e.g. '/hosts/command/search' under '/api/v1'), so resolving
        #    them against the origin during the crawl missed their real URL. Now
        #    that the base(s) are known (from the baseURL literal AND observed
        #    traffic), re-emit each path under every base. Dynamic — derived from
        #    the site, nothing hardcoded; GET variants that hit the SPA shell/404
        #    are dropped, POST variants are seeded un-sent (only sent if Probe
        #    POST is on, and only for read-allowlisted paths).
        self._relocate_mined_bases(domain, parent_url, base_root)
        dbg_ok('API endpoint probe sweep done', cat='scan', probes=probes,
               blocked=self.fuzz_blocked)
        self._log(f'API probe done: {domain} — {probes} request(s)')
        if self.fuzz_blocked:
            self._log(f'Fuzz safety list blocked {self.fuzz_blocked} request(s)')

    def _relocate_mined_bases(self, domain, parent_url, base_root):
        """Post-crawl relocation pass: re-emit each source-mined relative API
        path (self._mined_rel) under every learned API base. The frontend writes
        calls relative to axios's baseURL (e.g. '/hosts/command/search' under
        '/api/v1'), so resolving them against the origin during the crawl missed
        their real URL. Now that the base(s) are known — from the baseURL literal
        AND observed traffic — re-emit each path under every base.

        Each learned base yields (root, prefix, target_host); the relocated URL
        is root + prefix + path. Path-only bases (api_base_hints) sit on the page
        host exactly as before. Full-URL bases (api_base_urls) carry their own
        scheme+host+prefix so a cross-host API root (api.example.com while
        crawling app.example.com) is targeted directly — but every target is put
        through the crawl's scope check (_host_in_scope) first, so a same-
        registrable sibling is kept and a third-party host (evil.com) is dropped.
        Nothing out of scope is ever emitted. GET variants that hit the SPA
        shell/404 are dropped downstream; POST variants are seeded un-sent.
        Returns the number relocated."""
        relocated = 0
        bases = [(base_root.rstrip('/'), b, domain)
                 for b in sorted(self.api_base_hints)]
        bases += [(f'{scheme}://{netloc}', prefix, netloc)
                  for scheme, netloc, prefix in sorted(self.api_base_urls)]
        for root, base, target_host in bases:
            if not self._host_in_scope(target_host):
                continue          # never relocate onto an out-of-scope host
            for path, info in list(self._mined_rel.items()):
                if not self.running or len(self.assets) >= self.max_assets:
                    break
                low = path.lower()
                if base and (low.startswith(base.lower() + '/')
                             or low == base.lower()):
                    continue          # already an absolute path under this base
                full = f'{root}{base}{path}'
                if not self._host_in_scope(urlparse(full).netloc):
                    continue          # scope gate — out-of-scope target refused
                method = info['method']
                params = info.get('params') or {}
                # Source-recovered body field names → seed them as the POST body
                # template so the endpoint carries a correct body even before the
                # validation-error round-trip refines it. Nothing is sent here.
                body = (json.dumps({k: '' for k in params})
                        if params and method == 'POST' else '')
                if self._emit_spec_endpoint({
                        'url': full, 'parent': parent_url, 'method': method,
                        'params': params, 'body': body, 'ct': ''}) is not None:
                    relocated += 1
        if self.api_base_hints or self.api_base_urls:
            all_bases = sorted(self.api_base_hints) + [
                f'{s}://{h}{p}' for s, h, p in sorted(self.api_base_urls)]
            self._log(f'API base(s) {all_bases}: relocated '
                      f'{relocated} source-mined path(s)')
        return relocated

    def _find_username_field(self, pwd_el=None):
        """Pick the most likely username/email input. With pwd_el given, also uses
        position (a field at/above the password); pwd_el=None is the identifier-
        first case where the password isn't on screen yet."""
        keywords = ('user', 'email', 'login', 'name', 'account',
                    'usuario', 'correo', 'phone', 'tel',
                    'user', '用户', '账号', '帳號', '邮箱', '郵箱', '手机',
                    'utilisateur', 'benutzer', 'nome', 'usuário')
        try:
            els = self.driver.find_elements(
                By.CSS_SELECTOR,
                'input[type="text"], input[type="email"], input[type="tel"], '
                'input:not([type])')
        except Exception:
            dbg_warn('enumerating username field candidates failed', cat='scan')
            els = []
        candidates = []
        for e in els:
            try:
                if e.is_displayed():
                    candidates.append(e)
            except Exception:
                continue
        if not candidates:
            return None
        # Prefer a field whose attributes hint at a username/email
        for e in candidates:
            attrs = ' '.join(filter(None, [
                e.get_attribute('name'), e.get_attribute('id'),
                e.get_attribute('placeholder'),
                e.get_attribute('autocomplete')])).lower()
            if any(k in attrs for k in keywords):
                return e
        # Otherwise the last visible field positioned at/above the password
        # (skipped in the identifier-first flow where there's no password yet).
        if pwd_el is not None:
            try:
                py = pwd_el.location.get('y', 0)
                above = [e for e in candidates if e.location.get('y', 0) <= py]
                if above:
                    return above[-1]
            except Exception:
                dbg('positional username field pick failed', cat='scan')
        return candidates[0]

    # Multilingual hints for a login/submit button's visible text.
    _SUBMIT_KEYWORDS = (
        'log in', 'login', 'log on', 'sign in', 'signin', 'submit',
        'continue', 'enter', 'access',
        '登录', '登錄', '登入', '登 录', '提交', '进入',
        'entrar', 'iniciar', 'acceder', 'connexion', 'anmelden',
    )

    def _click_submit(self, pwd_el):
        """Click the most likely submit control of the form containing pwd_el.
        Prefers an explicit submit button, then a button whose text reads like
        a login action, then the first visible button — querying each tier
        separately so a stray (e.g. language-switch) button in the same form
        isn't clicked just because it comes first in the DOM."""
        try:
            scope = pwd_el.find_element(By.XPATH, './ancestor::form[1]')
        except Exception:
            scope = self.driver
        # Tier 1: real submit buttons/inputs.
        try:
            for btn in scope.find_elements(
                    By.CSS_SELECTOR,
                    'button[type="submit"], input[type="submit"], '
                    'input[type="image"]'):
                if btn.is_displayed():
                    self.driver.execute_script('arguments[0].click();', btn)
                    return True
        except Exception:
            pass
        # Tier 2: a button whose text/value looks like a login action.
        try:
            btns = scope.find_elements(
                By.CSS_SELECTOR, 'button, [role="button"], a.btn, input[type="button"]')
        except Exception:
            btns = []
        for btn in btns:
            try:
                if not btn.is_displayed():
                    continue
                txt = (btn.text or btn.get_attribute('value') or '').strip().lower()
                if txt and any(k in txt for k in self._SUBMIT_KEYWORDS):
                    self.driver.execute_script('arguments[0].click();', btn)
                    return True
            except Exception:
                continue
        # Tier 3: first visible button in the form.
        for btn in btns:
            try:
                if btn.is_displayed():
                    self.driver.execute_script('arguments[0].click();', btn)
                    return True
            except Exception:
                continue
        return False

    # Multilingual hints for "I agree to the terms / license" style checkboxes
    # that gate many login forms (e.g. a community-license consent box).
    _AGREE_KEYWORDS = (
        'agree', 'terms', 'consent', 'license', 'licence', 'accept',
        'policy', 'privacy', 'tos', 'condition', 'acknowledge', 'eula',
        'agreement', 'i have read', 'read and',
        '同意', '协议', '協議', '许可', '許可', '隐私', '隱私', '条款', '條款',
        'acuerdo', 'términos', 'terminos', 'aceptar',
        'accepter', 'conditions', 'einverstanden', 'zustimmen',
    )

    def _accept_agreements(self):
        """Tick any unchecked "I agree to the terms/license" checkboxes that
        commonly gate a login form. Generic across frameworks: matches by the
        checkbox's own attributes and its surrounding label text, and clicks the
        wrapping <label> when present so Vue/React component checkboxes
        (Element Plus, Ant Design, etc.) toggle correctly rather than the
        non-interactive hidden native input. Returns the number ticked."""
        try:
            boxes = self.driver.find_elements(
                By.CSS_SELECTOR, 'input[type="checkbox"]')
        except Exception:
            dbg_warn('enumerating agreement checkboxes failed', cat='scan')
            boxes = []
        clicked = 0
        for cb in boxes:
            try:
                if cb.is_selected():
                    continue
                attrs = ' '.join(filter(None, [
                    cb.get_attribute('name'), cb.get_attribute('id'),
                    cb.get_attribute('aria-label'),
                    cb.get_attribute('value')]))
                # Text of the nearest label / wrapper gives the human-readable
                # consent wording even when attributes are opaque.
                try:
                    surround = self.driver.execute_script(
                        'var e=arguments[0];'
                        'var l=e.closest("label");'
                        'if(!l && e.id){l=document.querySelector('
                        '  "label[for=\\""+e.id+"\\"]");}'
                        'if(!l){l=e.closest("[class*=checkbox]")||'
                        '  e.parentElement;}'
                        'return l?l.textContent:"";', cb) or ''
                except Exception:
                    dbg('reading checkbox label text failed', cat='scan')
                    surround = ''
                blob = (attrs + ' ' + surround).lower()
                if not any(k in blob for k in self._AGREE_KEYWORDS):
                    continue
                # Prefer clicking the wrapping label (component checkboxes hide
                # the real input); fall back to the input itself.
                target = cb
                try:
                    lab = cb.find_element(
                        By.XPATH,
                        './ancestor::label[1] | '
                        './ancestor::*[contains(@class,"checkbox")][1]')
                    if lab is not None:
                        target = lab
                except Exception:
                    pass
                self.driver.execute_script('arguments[0].click();', target)
                if not cb.is_selected():
                    # Component didn't latch via the label — toggle the input.
                    self.driver.execute_script('arguments[0].click();', cb)
                clicked += 1
                self._log('Accepted a terms/agreement checkbox before login.')
            except Exception:
                continue
        return clicked

    # Bound on how many active login interactions (reveal-click, identifier-first
    # 'Next', credential submit) one scan performs — caps credential submits (so a
    # wrong password can't trigger lockout) and limits disruption on no-login
    # sites. Reset to fresh on a successful login so a later session-drop can
    # re-authenticate.
    _LOGIN_MAX_TRIES = 6

    # Visible-text / href hints for a control that REVEALS the login form (a
    # header 'Log in' link or a modal trigger), and for a 'Next/Continue' button
    # in an identifier-first (username → next → password) flow.
    _LOGIN_TRIGGER_KEYWORDS = (
        'log in', 'login', 'log-in', 'sign in', 'signin', 'sign-in', 'log on',
        'entrar', 'iniciar sesión', 'iniciar sesion', 'acceder', 'accedi',
        'connexion', 'anmelden', 'my account', 'account',
        '登录', '登入', '登錄', '로그인', 'ログイン',
    )
    _NEXT_KEYWORDS = (
        'next', 'continue', 'proceed', 'siguiente', 'continuar', 'suivant',
        'weiter', 'avanti', 'próximo', 'proximo', '下一步', '继续', '繼續',
        '次へ', '다음',
    )

    def _visible_password_field(self):
        """First visible password input, or None."""
        try:
            for e in self.driver.find_elements(
                    By.CSS_SELECTOR, 'input[type="password"]'):
                if e.is_displayed():
                    return e
        except Exception:
            pass
        return None

    def _reveal_login(self) -> bool:
        """No password field on screen yet — click a control/link that looks like
        it opens the login form (a 'Log in' header link or a modal trigger), so the
        form appears. Returns True if something was clicked."""
        try:
            els = self.driver.find_elements(
                By.CSS_SELECTOR,
                'a, button, [role="button"], input[type="button"]')
        except Exception:
            dbg_warn('enumerating login-reveal controls failed', cat='scan')
            return False
        for el in els:
            try:
                if not el.is_displayed():
                    continue
                href = (el.get_attribute('href') or '').lower()
                blob = ' '.join(filter(None, [
                    (el.text or '').strip().lower(), href,
                    (el.get_attribute('aria-label') or '').lower(),
                    (el.get_attribute('title') or '').lower()]))
                if not blob:
                    continue
                hit = (any(k in blob for k in self._LOGIN_TRIGGER_KEYWORDS)
                       or any(p in href for p in
                              ('/login', '/signin', '/sign-in', '/auth',
                               '/account/login', '/users/sign_in')))
                if hit:
                    self._log('Opening the login form …')
                    self.driver.execute_script('arguments[0].click();', el)
                    self._wait_ready()
                    return True
            except Exception:
                continue
        return False

    def _click_button_text(self, scope_el, keywords) -> bool:
        """Click a visible button whose text/value matches `keywords`, within the
        form containing `scope_el` (or the whole page)."""
        try:
            scope = scope_el.find_element(By.XPATH, './ancestor::form[1]')
        except Exception:
            scope = self.driver
        try:
            btns = scope.find_elements(
                By.CSS_SELECTOR, 'button, [role="button"], '
                'input[type="submit"], input[type="button"]')
        except Exception:
            btns = []
        for btn in btns:
            try:
                if not btn.is_displayed():
                    continue
                txt = (btn.text or btn.get_attribute('value') or '').strip().lower()
                if txt and any(k in txt for k in keywords):
                    self.driver.execute_script('arguments[0].click();', btn)
                    return True
            except Exception:
                continue
        return False

    def _try_identifier_first(self) -> bool:
        """Modern identifier-first login: a username/email field + a Next/Continue
        button, with the password on the NEXT screen. Fill the username and
        advance; the caller re-checks for the password field afterwards."""
        if not self.username:
            return False
        user_el = self._find_username_field(None)
        if user_el is None:
            return False
        try:
            user_el.clear()
            user_el.send_keys(self.username)
            self._accept_agreements()
            if not self._click_button_text(user_el, self._NEXT_KEYWORDS):
                user_el.send_keys(Keys.RETURN)
            self._log('Identifier-first login — entered username, advancing …')
            self._wait_ready()
            return True
        except Exception:
            dbg_warn('identifier-first login step failed', cat='scan')
            return False

    def _login_succeeded(self) -> bool:
        """A still-visible password field after submit means the credentials /
        consent were rejected (or MFA/captcha is now required)."""
        return self._visible_password_field() is None

    def _try_login(self):
        """Authenticate with the supplied credentials. Handles a plain visible
        form, a login form hidden behind a 'Log in' trigger/modal (#1), and an
        identifier-first username→Next→password flow (#3). Doesn't latch on
        failure — the crawl retries on later pages and re-authenticates if the
        session drops (#2) — but is capped (_LOGIN_MAX_TRIES) to avoid lockout."""
        if self.logged_in or not (self.username or self.password):
            return False
        if self._login_tries >= self._LOGIN_MAX_TRIES:
            return False

        pwd_el = self._visible_password_field()
        # If no form is shown, try to reveal it / advance a multi-step flow — but
        # only early in the crawl, where the login lives. A deep page that bounces
        # back to a login shows the form directly (handled below).
        if pwd_el is None and len(self.visited) <= 4:
            if self._reveal_login():
                self._login_tries += 1
                pwd_el = self._visible_password_field()
            if pwd_el is None and self._try_identifier_first():
                self._login_tries += 1
                pwd_el = self._visible_password_field()
        if pwd_el is None:
            return False

        self._login_tries += 1
        user_el = self._find_username_field(pwd_el)
        try:
            if user_el is not None and self.username:
                user_el.clear()
                user_el.send_keys(self.username)
            if self.password:
                pwd_el.clear()
                pwd_el.send_keys(self.password)
            # Many panels gate the submit behind an "I agree to the terms /
            # license" checkbox — tick those first.
            self._accept_agreements()
            self._log('Login form detected — submitting credentials …')
            if not self._click_submit(pwd_el):
                pwd_el.send_keys(Keys.RETURN)
            self._wait_ready()
            if self._login_succeeded():
                self.logged_in = True
                self._login_tries = 0
                dbg_ok('login submitted; password field gone', cat='scan',
                       tries=self._login_tries)
                self._log('Login submitted — proceeding into authenticated area.')
                return True
            dbg_warn('login may have failed; password field still present',
                     cat='scan', tries=self._login_tries)
            self._log('Login may have failed — password field still present '
                      '(check credentials / captcha / MFA / consent). '
                      'Will retry on later pages.')
            return False
        except Exception as e:
            dbg_exc('login attempt error', cat='scan')
            self._log(f'Login attempt error: {e}')
            return False

    def _capture_login_page(self, target, domain):
        """The login page the entry target forwarded to (/ → /login), captured
        before logging in — the only moment the browser shows it: afterwards
        every visit lands past it, and the tree would read / (redirect) →
        /dashboard with the login missing. Returns its node (parent = target),
        or None when the browser stayed on the target, left the host, shows no
        password field, or there are no credentials to log in with."""
        if self.logged_in or not (self.username or self.password):
            return None
        try:
            cur = self.driver.current_url or ''
        except Exception:
            dbg_warn('reading current_url for login-page capture failed', cat='scan')
            return None
        if (not cur or self._norm(cur) == self._norm(target)
                or urlparse(cur).netloc != domain
                or self._visible_password_field() is None):
            return None
        node = self._extract(cur, target)
        self._capture_http(node, cur)
        node.links = sorted(self._collect_links(cur, domain))
        return node

    def _emit_login_node(self, parent_url, domain):
        """Emit the pending login page (see _capture_login_page) under
        `parent_url` — the target's node — with the entrance's pre-crawl
        traffic (the login POST) as its data-out. Returns its URL, or None when
        nothing is pending. Fires once per scan."""
        node, self._login_node = self._login_node, None
        if node is None:
            return None
        node.parent_url = parent_url
        observed = self._initial_observed or []
        node.out_requests = [
            {'method': o['method'], 'url': o['url'],
             'params': o['params'], 'via': 'xhr'}
            for o in observed]
        node.scanned = True
        if self.on_node:
            self.on_node(node)
        if observed:
            self._discover_assets(node, domain, observed)
        return node.url

    def _maybe_relogin(self):
        """Already logged in, but a page shows a login form again — the session
        probably dropped. Re-authenticate (credentials can; a static cookie
        can't). Capped by _LOGIN_MAX_TRIES."""
        if not (self.username or self.password):
            return
        if self._login_tries >= self._LOGIN_MAX_TRIES:
            return
        if self._visible_password_field() is not None:
            self._log('Login form reappeared — session may have dropped; '
                      're-authenticating …')
            self.logged_in = False
            self._try_login()

    def _norm(self, url):
        """Normalise a URL for dedup/visited tracking (see `norm_url`)."""
        return norm_url(url)

    def _path_key(self, url):
        """A URL's identity WITHOUT its query — scheme+host+path (SPA hash route
        kept). Groups every query-string variant of one page (`?tab=`, `?page=`,
        a row/employee id, cache-busters) under a single 'template' key for the
        per-template query-variant cap."""
        p = urlparse(url)
        frag = p.fragment if p.fragment.startswith(('/', '!')) else ''
        return p._replace(query='', params='', fragment=frag).geturl().rstrip('/')

    def _variant_allowed(self, url) -> bool:
        """Whether this URL may be crawled under the per-template query-variant
        cap. A URL with no query, or a variant already admitted for its path,
        always passes. Otherwise it passes only while the path has fewer than
        `query_variant_cap` distinct variants. Aggressive (cap None) always
        passes — no restraint. See `_record_variant`."""
        cap = self._query_variant_cap
        if cap is None:
            return True
        q = urlparse(url).query
        if not q:
            return True
        seen = self._path_variants.get(self._path_key(url))
        return seen is None or q in seen or len(seen) < cap

    def _record_variant(self, url):
        """Record a just-crawled query variant against its path, so the cap counts
        it. No-op for query-less URLs and for the uncapped (Aggressive) mode."""
        if self._query_variant_cap is None:
            return
        q = urlparse(url).query
        if q:
            self._path_variants.setdefault(self._path_key(url), set()).add(q)

    def _load_entry(self, target, attempts=3):
        """Load the entry target, retrying transient connection/DNS error pages.
        Headless geckodriver flakes on dnsNotFound even when the host resolves
        fine, and one bad initial load used to abort the entire scan with a raw
        stacktrace. Retries a few times, then raises a clean, actionable error."""
        for i in range(attempts):
            if not self.running:
                return
            err = None
            try:
                self.driver.get(target)
                self._wait_ready()
            except Exception as e:
                dbg_warn('entry load attempt raised', cat='scan', attempt=i + 1, err=e)
                err = str(e)
            try:
                cur = self.driver.current_url or ''
            except Exception:
                dbg_warn('reading current_url after entry load failed', cat='scan')
                cur = ''
            if not err and not cur.startswith('about:neterror'):
                dbg_ok('entry target loaded', cat='scan', attempt=i + 1)
                return
            self._log(f'Entry load failed (attempt {i + 1}/{attempts}): '
                      f'{target} — retrying…')
            if i < attempts - 1:
                for _ in range(10):
                    if not self.running:
                        return
                    time.sleep(0.2)
        dbg_err('entry target unreachable after retries', cat='scan', attempts=attempts)
        raise RuntimeError(
            f'Could not load {target} — connection/DNS error page after '
            f'{attempts} attempts. Check the target is reachable '
            f'(e.g. try the www. host).')

    def scan(self, target: str, max_pages=None, seed_urls=None):
        """Run the full crawl against `target` (blocking; intended to run on a
        background thread).

        Loads the entry page, optionally logs in, then breadth-first crawls
        same-host links (plus any `seed_urls`); `max_pages` caps the page count
        when set, but None (the default) crawls every in-scope page found, emitting nodes
        via on_node and discovering scripts, API endpoints and sibling hosts as
        it goes. Finishes by running the active API probe and firing on_done.
        Reads self.running so stop() can interrupt it."""
        dbg_info('scan start', cat='scan', mode=self.mode,
                 scan_type=self.scan_type, max_pages=max_pages,
                 seeds=len(seed_urls or []), auth_scan=self.auth_scan)
        self.running = True
        self.failed = False
        self.stopped = False
        self.logged_in = False
        self._login_tries = 0
        self.visited.clear()
        self.assets.clear()
        self._probed_forms.clear()
        self._path_variants.clear()
        self._variant_capped_logged.clear()
        self.shell_hash = None
        # Requests captured on the entrance page (incl. the login request) before
        # the crawl loop reloads it and wipes the in-page network log.
        self._initial_observed = []
        self._initial_url = self._norm(target)
        # The login page the target forwarded to, pending emission under the
        # target node (see _capture_login_page / _emit_login_node).
        self._login_node = None
        domain = urlparse(target).netloc
        # Registrable domain so API/script discovery also picks up calls to
        # sibling subdomains (api.*, auth.*, cdn.*) — common on real sites.
        # Page navigation still stays on the exact entry host (set in the loop).
        self.base_domain = _registrable_domain(domain)
        self._entry_host = _host_only(domain)
        self.subs_seen.clear()

        # Fuzzing scan type: no browser crawl — just fuzz the path wordlist
        # against the host (respecting the intensity mode) and finish.
        if self.scan_type == 'fuzzing':
            try:
                self._run_fuzz(target)
            except Exception as e:
                self.failed = True
                dbg_exc('fuzzing scan fatal', cat='scan')
                self._log(f'Fuzzing fatal: {e}')
            finally:
                self.running = False
                dbg_ok('fuzzing scan done', cat='scan', probed=len(self.assets),
                       failed=self.failed)
                self._log(f'Done. {len(self.assets)} path(s) probed.')
                if self.on_done:
                    self.on_done()
            return

        # Active subdomain enumeration (Aggressive only): pull names from
        # certificate transparency so we surface hosts the site never links to.
        # Best-effort and non-blocking to the crawl; passive collection covers
        # Stealth/Normal. Runs once, before the crawl, in its own thread.
        if (self.subdomain_discovery and self.on_subdomain
                and self.mode == 'Aggressive'):
            threading.Thread(target=self._enumerate_subdomains_crtsh,
                             daemon=True).start()

        try:
            if not SELENIUM_AVAILABLE:
                raise RuntimeError('Selenium not installed: pip install selenium')
            self._init_driver()
            dbg_info('loading entry target', cat='scan')
            self._log(f'Loading {target}')
            self._load_entry(target)

            # A target that forwards to a login page (/ → /login): capture that
            # page while its form is still shown — once logged in the browser
            # never lands on it again (see _capture_login_page).
            login_node = self._capture_login_page(target, domain)

            # Auto-fill a login form with supplied credentials, if present
            self._try_login()

            # Snapshot the entrance page's live traffic now — this includes the
            # login request (POST username/password). The crawl loop reloads
            # /entrance and wipes the in-page log, so without this the login
            # request would be lost. It becomes the entrance node's data-out and
            # (as a child API node) the data-in of the node behind the login.
            try:
                self._initial_observed = self._collect_api_calls(domain)
            except Exception:
                dbg_warn('capturing entrance-page traffic failed', cat='scan')
                self._initial_observed = []

            # The initial node is the page the user actually targeted, even if
            # login navigated the browser elsewhere (e.g. a security entrance
            # that redirects to a dashboard once authenticated). Seed the crawl
            # with that target first so it is node #0, then also seed wherever
            # login landed so the authenticated area is still discovered.
            domain = urlparse(target).netloc
            queue: deque = deque([(target, None)])
            # The login page joins the tree only if logging in through it
            # worked; it is emitted right after the target node (node #0), and
            # the landing page nests under it: target → login → landing.
            if login_node is not None and self.logged_in:
                self._login_node = login_node
                self.visited.add(self._norm(login_node.url))
            landed = self.driver.current_url or target
            # The entry redirected to a DIFFERENT host of the same site — the
            # classic apex → www (or a http→https host rewrite). Adopt the
            # landing host as the crawl domain so the whole site is crawled under
            # this graph instead of being deferred to a subdomain sub-scan (which
            # would leave the primary graph a single dead node). Same-site only,
            # so a genuine off-site forward is left alone.
            lhost = _host_only(urlparse(landed).netloc)
            if (lhost and lhost != _host_only(domain) and self._same_site(lhost)):
                self._log(f'  Entry redirected {_host_only(domain)} → {lhost}; '
                          f'crawling the landing host.')
                domain = urlparse(landed).netloc
                self._entry_host = lhost
                self.base_domain = _registrable_domain(domain)
            if (self._norm(landed) != self._norm(target)
                    and _host_only(urlparse(landed).netloc) == _host_only(domain)):
                queue.append((landed, login_node.url if self._login_node
                              else target))
            # The login page's own links (register, forgot-password, …).
            for link in (self._login_node.links if self._login_node else []):
                queue.append((link, self._login_node.url))
            # Extra seeds: real pages discovered for this host elsewhere (e.g.
            # <a href> links found on the primary site). Lets a sub-scan crawl a
            # host whose bare '/' is a dead end / redirect. Scoped to this host;
            # scope_pattern still applies (parent_url set → _in_scope honoured).
            for s in (seed_urls or []):
                if (self._norm(s) != self._norm(target)
                        and _host_only(urlparse(s).netloc) == _host_only(domain)):
                    queue.append((s, target))

            while (queue and self.running
                   and (max_pages is None or len(self.visited) < max_pages)):
                url, parent_url = queue.popleft()
                norm = self._norm(url)

                # Host compare is case/port-insensitive (see _consider_link): an
                # entry host of 'Example.com' or an apex that redirects to 'www'
                # must still crawl the site's own links, not drop them all. The
                # seed target itself (parent_url None) is never host-gated, so an
                # entry that forwards cross-host is still visited to produce its
                # redirect node and landing page.
                if norm in self.visited:
                    continue
                if parent_url is not None and \
                        _host_only(urlparse(url).netloc) != _host_only(domain):
                    continue
                # Honour the scope filter, but never skip the seed target itself.
                if parent_url is not None and not self._in_scope(url):
                    continue
                # Per-template query-variant cap (Stealth/Normal; Aggressive
                # unlimited). The seed target itself (parent_url None) is never
                # capped. Announce each capped path once so the skip is visible.
                if parent_url is not None and not self._variant_allowed(url):
                    pk = self._path_key(url)
                    if pk not in self._variant_capped_logged:
                        self._variant_capped_logged.add(pk)
                        dbg_warn('query-variant cap reached; skipping variants',
                                 cat='scan', cap=self._query_variant_cap, mode=self.mode)
                        self._log(
                            f'  Variant cap reached for {urlparse(url).path or "/"}'
                            f' ({self._query_variant_cap} variants in {self.mode})'
                            f' — skipping further ?query variations; use '
                            f'Aggressive for every variant.')
                    continue

                self.visited.add(norm)
                self._record_variant(url)
                self._log(f'[{len(self.visited)}'
                          f'{"/" + str(max_pages) if max_pages is not None else ""}'
                          f'] {url[:70]}')

                dbg_info('crawling page', cat='scan', n=len(self.visited),
                         max=max_pages)
                try:
                    self._throttle()
                    self.driver.get(url)
                    self._wait_ready()
                    if not self.logged_in:
                        self._try_login()
                    else:
                        self._maybe_relogin()

                    # If the browser ended on a different same-domain URL (a
                    # server or client-side redirect — e.g. a security entrance
                    # that forwards to the app once authenticated), record the
                    # requested URL as a redirect node and treat the FINAL URL
                    # as the real page beneath it. This keeps the hierarchy
                    # entrance -> landing -> rest, instead of hanging the landing
                    # page's content off the URL that merely forwarded to it.
                    # The entrance's pre-crawl traffic (the login request)
                    # belongs to the captured login page when there is one.
                    entry_traffic = (norm == self._initial_url
                                     and self._login_node is None
                                     and self._initial_observed)
                    final = self.driver.current_url or url
                    final_norm = self._norm(final)
                    if (final_norm != norm
                            and _host_only(urlparse(final).netloc)
                                == _host_only(domain)
                            and final_norm not in self.visited):
                        rnode = SiteNode(url, node_type='redirect',
                                         parent_url=parent_url)
                        self._capture_http(rnode, url)
                        rnode.node_type = 'redirect'
                        rnode.links = [final]
                        # The forwarding page's own traffic (e.g. the login
                        # request the entrance page made) is its data-out.
                        if entry_traffic:
                            rnode.out_requests = [
                                {'method': o['method'], 'url': o['url'],
                                 'params': o['params'], 'via': 'xhr'}
                                for o in self._initial_observed]
                        rnode.scanned = True
                        if self.on_node:
                            self.on_node(rnode)
                        if entry_traffic:
                            self._discover_assets(rnode, domain,
                                                  self._initial_observed)
                        # The page lands under the login it went through.
                        login_url = (self._emit_login_node(rnode.url, domain)
                                     if norm == self._initial_url else None)
                        # Continue, building the real page node for the final URL
                        # as a child of the redirect node.
                        self.visited.add(final_norm)
                        self._record_variant(final)
                        parent_url = login_url or rnode.url
                        url, norm = final, final_norm

                    node = self._extract(url, parent_url)
                    self._capture_http(node, url)
                    # Authenticated scan: a page behind auth (401, or a visible
                    # login form) prompts once per host; on form login the browser
                    # is now authenticated, so re-capture to reflect it.
                    if (self.auth_scan
                            and self._maybe_prompt_auth(
                                node, url,
                                force=self._visible_password_field() is not None)):
                        self._capture_http(node, url)
                    self._mark_redirect(node)

                    # Remember the SPA/index HTML shell so we can later tell
                    # real data endpoints from catch-all route fallbacks.
                    if self.shell_hash is None and \
                            (node.content_type or '').lower().startswith('text/html'):
                        self.shell_hash = self._sig(node.resp_body)

                    found = self._collect_links(url, domain)
                    # URL the browser is actually on for this first harvest. The
                    # post-interaction re-harvest below runs only if we're still
                    # here afterwards (guards against mis-attributing another
                    # page's links once an interaction navigated away).
                    try:
                        before_norm = self._norm(self.driver.current_url or url)
                    except Exception:
                        dbg('reading current_url before re-harvest failed', cat='scan')
                        before_norm = norm
                    found |= self._collect_clickable_routes(domain)
                    # Simulate a user: search + click non-destructive controls so
                    # the page fires its read-style API calls (revealing params
                    # like orderBy/page/search) before we snapshot the traffic.
                    found |= self._interact(domain)
                    # Interaction can reveal <a href> that wasn't in the DOM at
                    # the first snapshot (tab panels, modals, newly loaded rows);
                    # harvest again — but only if still on this page (see helper).
                    found |= self._reharvest_links_if_unmoved(url, domain,
                                                              before_norm)
                    node.links = sorted(found)
                    node.scanned = True

                    # Requests this page actually made (real XHR/fetch incl.
                    # POST bodies) become its "data out" — the requests it can
                    # use. Collected generically from the fetch/XHR instrumentation.
                    observed = self._collect_api_calls(domain)
                    # Restore the entrance page's pre-crawl traffic (incl. the
                    # login request), wiped when the loop reloaded this page.
                    if entry_traffic and norm == self._initial_url:
                        have = {(o['method'], o['url']) for o in observed}
                        observed = self._initial_observed + [
                            o for o in observed
                            if (o['method'], o['url']) not in have]
                    node.out_requests = [
                        {'method': o['method'], 'url': o['url'],
                         'params': o['params'], 'via': 'xhr'}
                        for o in observed]

                    if self.on_node:
                        self.on_node(node)
                    # A logged-in target that serves its own page (no forward):
                    # the login page still sits right under it.
                    if norm == self._initial_url:
                        self._emit_login_node(url, domain)
                    for link in node.links:
                        # Skip already-visited links, and query variants of a
                        # path that has already hit its cap (keeps the frontier
                        # from ballooning with hundreds of same-view variants).
                        if (self._norm(link) not in self.visited
                                and self._variant_allowed(link)):
                            queue.append((link, url))

                    # Discover JS bundles & API endpoints for this page
                    self._discover_assets(node, domain, observed)
                except Exception as e:
                    dbg_exc('page crawl error', cat='scan', n=len(self.visited))
                    self._log(f'Error: {url[:50]} -> {e}')

            # The Browser scanner NAVIGATES only — it crawls, clicks and interacts
            # via Selenium and discovers endpoints from the pages/JS/traffic it
            # actually loads (_discover_assets). It does NOT brute-force or guess
            # paths: all active path/file/API/subdomain fuzzing lives in the
            # Fuzzing scan type (_run_fuzz). Run a Fuzzing scan on the same target
            # to add those findings to this same graph.

        except Exception as e:
            self.failed = True
            msg = str(e)
            if 'neterror' in msg or 'Reached error page' in msg:
                dbg_err('scan failed: could not connect to target', cat='scan', err=e)
                self._log('Scan failed: could not connect to the target '
                          '(DNS/connection error). Verify the URL is reachable.')
            else:
                dbg_exc('scanner fatal error', cat='scan')
                self._log(f'Scanner fatal: {e}')
        finally:
            self.running = False
            if self.driver:
                # Capture browser geometry before killing it so the next run
                # can restore the same size/position.
                try:
                    pos = self.driver.get_window_position()
                    sz  = self.driver.get_window_size()
                    self.last_browser_rect = (
                        f"{sz['width']}x{sz['height']}+{pos['x']}+{pos['y']}")
                except Exception:
                    dbg_warn('saving browser geometry failed', cat='scan')
                try:
                    self.driver.quit()
                except Exception:
                    dbg_warn('driver quit failed', cat='scan')
            dbg_ok('scan done', cat='scan', pages=len(self.visited),
                   assets=len(self.assets), subs=len(self.subs_seen),
                   failed=self.failed)
            self._log(f'Done. {len(self.visited)} pages scanned.')
            if self.on_done:
                self.on_done()

    def _run_fuzz(self, target):
        """Fuzzing scan type: no browser. Fuzz EVERYTHING a fuzzer can — pages,
        files (stem×extension), directories, API endpoints, common/metadata files
        (robots/sitemap, mined for more paths) AND subdomains (passive crt.sh +
        active DNS brute, which spawn their own Fuzzing sub-scans). Uses requests
        directly (no Selenium), honours the scope, and is paced/scaled by the
        intensity mode. The whitelist does not apply (GET path discovery only)."""
        if not REQUESTS_AVAILABLE:
            dbg_warn('fuzzing scan needs requests package; aborting', cat='scan')
            self._log('Fuzzing needs requests: pip install requests')
            return
        domain = urlparse(target).netloc
        dbg_info('fuzzing scan (no browser)', cat='scan', mode=self.mode,
                 targets=','.join(sorted(self.fuzz_targets)))
        self._log(f'Fuzzing {target} ({self.mode} mode, no browser)')
        # Entrance node so discovered paths hang off the target as children.
        # Marked anchor-only: if the graph already holds this URL (e.g. from a
        # prior Browser crawl), the app keeps the richer existing node rather
        # than overwriting it with this bare requests-only fetch.
        root = SiteNode(target, node_type='page', parent_url=None)
        root._anchor_only = True
        self._throttle()
        self._capture_http(root, target)
        if self._maybe_prompt_auth(root, target):
            self._capture_http(root, target)
        root.scanned = True
        self.assets.add(self._norm(target))   # don't re-probe the entrance
        if self.on_node:
            self.on_node(root)
        # Learn the catch-all soft-404 shell (if any) so HTML pages can be kept
        # without a 200-for-everything SPA flooding the graph.
        self._learn_soft404(target)
        # Subdomain fuzzing (primary scan only — sub-scans set
        # subdomain_discovery=False): passive crt.sh + active DNS brute, each
        # discovered host spawning its own Fuzzing sub-scan. Runs in the
        # background so the host's own content fuzzing proceeds in parallel.
        # Only when Subdomain is ticked in Manage fuzzer-scan.
        subs = None
        if (self.running and self.subdomain_discovery and self.on_subdomain
                and 'subdomain' in self.fuzz_targets):
            subs = threading.Thread(target=self._fuzz_subdomains, daemon=True)
            subs.start()
        # Path / file / directory / API wordlist fuzzing under the host root, when
        # Directory is ticked (on every subdomain's sub-scan too). Subdomain only
        # stops at each host's root.
        if self.running and 'directory' in self.fuzz_targets:
            self._probe_api_endpoints(domain, target)
        # Let the subdomain brute-force finish: it stops as soon as the scan does.
        if subs is not None:
            while subs.is_alive() and self.running:
                subs.join(0.2)

    def stop(self):
        """Request the crawl to stop: clears the running flag (the loop checks
        it) and marks the run as user-stopped."""
        dbg_info('scan stop requested', cat='scan', pages=len(self.visited))
        self.running = False
        self.stopped = True


